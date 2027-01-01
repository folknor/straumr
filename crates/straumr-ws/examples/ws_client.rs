use std::time::Duration;
use straumr_ws::{ClientHandshake, Dialer, blocking};

const ADDRESS: &str = "127.0.0.1:8081";
const TIMEOUT: Duration = Duration::from_secs(5);

#[expect(clippy::print_stdout, reason = "display the echo reply")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dialer = Dialer::new().with_timeout(straumr_base::time::Timeout::After(TIMEOUT));
    let url = format!("ws://{ADDRESS}/ws");
    let (mut ws, _) = blocking::dial(&url, &ClientHandshake::template(), &dialer)?;
    ws.get_mut()
        .set_read_timeout(straumr_base::time::Timeout::After(TIMEOUT));
    ws.get_mut()
        .set_write_timeout(straumr_base::time::Timeout::After(TIMEOUT));
    ws.send_text("hello")?;
    println!("{}", ws.read()?.as_text().ok_or("expected a text echo")?);
    ws.shutdown()?;
    Ok(())
}
