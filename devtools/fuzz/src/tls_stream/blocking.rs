//! The calls of a blocking stream, one after the other as the script has them.

use super::*;

pub fn run(mut run: Run<'_>, conn: Connection) {
    let lent = Lent(Rc::clone(&run.world));
    let mut stream = match guarded(|| Stream::new(lent, conn)) {
        None => return,
        Some(Err(error)) => return run.not_opened(&error),
        Some(Ok(stream)) => stream,
    };
    run.opened(&stream);
    let ops = run.script.ops.clone();
    for (op, _) in ops {
        call(&mut run, &mut stream, op);
        run.owes(stream.output_owed());
    }
    let until_done = |run: &mut Run<'_>, stream: &mut Stream, op: Op| {
        while call(run, stream, op) {
            straumr_fuzz_engine::turn();
        }
    };
    until_done(&mut run, &mut stream, Op::Flush);
    if run.may_write() {
        // Whatever became of the input.
        let before = run.accepted;
        until_done(&mut run, &mut stream, Op::Write(1));
        assert!(run.accepted > before || run.output.is_some());
        until_done(&mut run, &mut stream, Op::Flush);
    }
    loop {
        straumr_fuzz_engine::turn();
        let mode = if run.output.is_some() {
            Mode::PastOutput
        } else {
            Mode::Plain
        };
        let done = run.input.is_some() && run.delivered == run.witness.data;
        let again = call(&mut run, &mut stream, Op::Read(mode, 5000));
        if done {
            return run.finish(&stream);
        }
        if again {
            let mut world = run.world.borrow_mut();
            if !world.waiting() && !world.rest(run.script.finale) {
                drop(world);
                return run.finish(&stream);
            }
        }
    }
}

/// Whether to make it again.
fn call(run: &mut Run<'_>, stream: &mut Stream, op: Op) -> bool {
    let owed = stream.output_owed();
    let before = run.before(op, owed);
    let flushes = run.world.borrow().flushes;
    match op {
        Op::Read(mode, size) => read(run, stream, mode, size),
        Op::Write(size) => {
            let data: Vec<u8> = (run.accepted..run.accepted + size)
                .map(|at| pattern(false, at))
                .collect();
            run.begin(Call::default());
            let wrote = guarded(|| stream.write(&data));
            run.settle();
            finished(wrote, |came| run.wrote(&before, size, came))
        }
        Op::Flush => {
            run.begin(Call::default());
            // Whoever sends in the middle of a read of his own hears of a loss there.
            let mut heard = None;
            let flushed = guarded(|| {
                let (flushed, lost) = read_past_loss(|| stream.flush());
                heard = lost.map(|error| error.kind());
                flushed
            });
            run.settle();
            if before.output.is_none() && !run.closed_by_peer() {
                let world = run.world.borrow();
                let lost = world.lost.filter(|_| world.loss_counts());
                if let Some(kind) = lost {
                    assert_eq!(heard.map(Verdict::Other), Some(Verdict::below(kind)));
                } else if world.lost.is_none() {
                    assert_eq!(heard, None, "nothing was lost");
                }
            }
            finished(flushed, |came| run.flushed(&before, came, flushes))
        }
        Op::Close => {
            run.begin(Call::default());
            run.leave(&before);
            let closed = guarded(|| stream.close());
            run.settle();
            finished(closed, |came| run.ended(&before, came))
        }
        Op::Update => {
            if run.updates == 8 {
                return false;
            }
            run.begin(Call::default());
            let asked = guarded(|| stream.request_key_update());
            run.settle();
            if let Some(Ok(())) = asked {
                assert_eq!(run.script.version, ProtocolVersion::TLSv1_3);
                run.accepts(&before);
                if run.witness.error.is_none() {
                    run.witness.request_key_update();
                }
                run.updates += 1;
                run.marks.reached("new keys");
            }
            if let Some(Err(error)) = &asked
                && Error::of(error) == Some(&Error::InappropriateState)
                && before.output.is_none()
            {
                // It is only this call that is refused.
                assert!(run.script.version == ProtocolVersion::TLSv1_2 && !before.refuses);
                return false;
            }
            finished(asked, |came| run.output_came(&before, came))
        }
    }
}

fn finished<T>(result: Option<io::Result<T>>, judge: impl FnOnce(&Came<T>)) -> bool {
    let came = match result {
        // The transport has panicked.
        None => return false,
        Some(Ok(done)) => Came::Ready(done),
        Some(Err(error)) if error.kind() == ErrorKind::WouldBlock => Came::Later,
        Some(Err(error)) => Came::Failed(error),
    };
    judge(&came);
    matches!(came, Came::Later)
}

fn read(run: &mut Run<'_>, stream: &mut Stream, mode: Mode, size: usize) -> bool {
    run.begin(Call {
        until_loss: mode == Mode::UntilLoss,
        ..Call::default()
    });
    let mut buf = vec![0; size];
    let mut heard = None;
    let read = guarded(|| {
        let (read, lost) = match mode {
            Mode::Plain => (stream.read(&mut buf), None),
            Mode::PastOutput => (stream.read_past_output(&mut buf), None),
            Mode::PastLoss => read_past_loss(|| stream.read(&mut buf)),
            Mode::UntilLoss => read_until_loss(|| stream.read(&mut buf)),
        };
        heard = Some(lost.map(|error| error.kind()));
        read
    });
    run.settle();
    let Some(read) = read else {
        run.marks.reached("panic");
        return false;
    };
    if size == 0 {
        assert_eq!(read.unwrap(), 0);
        let world = run.world.borrow();
        assert_eq!(world.call.input_calls + world.call.output_calls, 0);
        return false;
    }
    if matches!(mode, Mode::PastLoss | Mode::UntilLoss) {
        told(run, heard.flatten());
    }
    let came = match read {
        Ok(n) => Came::Ready(buf[..n].to_vec()),
        Err(error) => Came::Failed(error),
    };
    run.read_came(mode, &came, None, stream.output_owed());
    matches!(came, Came::Failed(_)) && run.input.is_none()
}

/// The loss is said beside whatever the read came to.
fn told(run: &Run<'_>, heard: Option<ErrorKind>) {
    let world = run.world.borrow();
    let Some(Verdict::Other(kind)) = run.output.as_ref().filter(|_| world.lost.is_some()) else {
        return assert_eq!(heard, None, "nothing was lost");
    };
    if world.loss_counts() && !run.closed_by_peer() {
        assert_eq!(heard, Some(*kind), "the loss was not said");
    } else {
        assert!(heard.is_none_or(|heard| heard == *kind));
        assert!(heard.is_none() || world.loss != Some(Loss::OfGoodbye));
    }
}
