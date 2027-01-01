//! Standalone child. Read the plan beside this copy even when PATH,
//! the working directory and the entire environment belong to the product.
mod wire;
use std::{
    env, fs,
    io::{self, Write},
    process, thread,
    time::Duration,
};
use wire::*;

fn close_stdout() {
    io::stdout().flush().unwrap();
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn close(fd: i32) -> i32;
        }
        // SAFETY: this single-threaded program owns its inherited stdout.
        // No subsequent operation may use stdout after this point.
        assert_eq!(unsafe { close(1) }, 0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        // SAFETY: the inherited pipe belongs to this single-threaded process.
        let handle = io::stdout().as_raw_handle();
        assert!(!handle.is_null() && handle as isize != -1);
        unsafe { drop(OwnedHandle::from_raw_handle(handle)) };
    }
}

#[expect(
    clippy::print_stdout,
    reason = "return the requested environment value to the parent test"
)]
fn main() {
    let exe = env::current_exe().unwrap();
    let bytes = fs::read(plan(&exe)).unwrap();
    let mut rest = bytes.as_slice();
    let mut closed = false;
    while let Some((&tag, body)) = rest.split_first() {
        let len = u32::from_le_bytes(body[..4].try_into().unwrap()) as usize;
        let data;
        (data, rest) = body[4..].split_at(len);
        let number = || u64::from_le_bytes(data.try_into().unwrap());
        if matches!(tag, OUT | ECHO | CLOSE | FLOOD | ENV) {
            assert!(!closed);
        }
        match tag {
            OUT => io::stdout().write_all(data).unwrap(),
            ERR => io::stderr().write_all(data).unwrap(),
            EXIT => process::exit(data[0].into()),
            BLOCK => loop {
                thread::park();
            },
            ECHO => {
                use io::Read;
                let mut buf = [0; 8192];
                let mut input = io::stdin().lock();
                let mut output = io::stdout().lock();
                loop {
                    let n = input.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    output.write_all(&buf[..n]).unwrap();
                    output.flush().unwrap();
                }
            }
            CLOSE => {
                close_stdout();
                closed = true;
            }
            #[cfg(unix)]
            TERMINATE => {
                unsafe extern "C" {
                    fn raise(signal: i32) -> i32;
                }
                // SAFETY: SIGKILL terminates only this process and writes no core.
                unsafe {
                    raise(9);
                }
                panic!("SIGKILL failed");
            }
            #[cfg(not(unix))]
            TERMINATE => process::abort(),
            FLOOD => {
                use io::Read;
                io::copy(&mut io::repeat(b'x').take(number()), &mut io::stdout()).unwrap();
            }
            ENV => print!(
                "{}",
                env::var(std::str::from_utf8(data).unwrap()).unwrap_or_default()
            ),
            PID => {
                let temp = exe.with_added_extension("new");
                fs::write(&temp, process::id().to_string()).unwrap();
                fs::rename(temp, exe.with_added_extension("pid")).unwrap();
            }
            // real-time: simulate a process that stays alive after closing its output.
            DELAY => thread::sleep(Duration::from_millis(number())),
            REQUIRE_LAST => {
                if env::args_os().skip(1).last().as_deref()
                    != Some(std::ffi::OsStr::new(
                        std::str::from_utf8(&data[1..]).unwrap(),
                    ))
                {
                    process::exit(data[0].into());
                }
            }
            _ => panic!("unknown child operation"),
        }
        if !closed {
            io::stdout().flush().unwrap();
        }
    }
}
