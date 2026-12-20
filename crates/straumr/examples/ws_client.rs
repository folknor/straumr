use std::time::Duration;
use straumr::ws::{ClientHandshake, Dialer, blocking};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dialer = Dialer::new().with_timeout(Duration::from_secs(5));
    let (mut ws, _) = blocking::dial("ws://127.0.0.1:8081/ws", &ClientHandshake::new(), &dialer)?;
    ws.get_mut().set_read_timeout(Some(Duration::from_secs(5)));
    ws.get_mut().set_write_timeout(Some(Duration::from_secs(5)));
    ws.send_text("hello")?;
    println!("{}", ws.read()?.as_text().ok_or("expected a text echo")?);
    Ok(())
}
