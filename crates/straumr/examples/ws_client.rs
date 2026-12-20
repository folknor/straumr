#[path = "support/ws_endpoint.rs"]
mod ws_endpoint;

use std::time::Duration;
use straumr::ws::{ClientHandshake, Dialer, blocking};

const TIMEOUT: Duration = Duration::from_secs(5);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dialer = Dialer::new().with_timeout(TIMEOUT);
    let url = format!("ws://{}/ws", ws_endpoint::ADDRESS);
    let (mut ws, _) = blocking::dial(&url, &ClientHandshake::new(), &dialer)?;
    ws.get_mut().set_read_timeout(Some(TIMEOUT));
    ws.get_mut().set_write_timeout(Some(TIMEOUT));
    ws.send_text("hello")?;
    println!("{}", ws.read()?.as_text().ok_or("expected a text echo")?);
    Ok(())
}
