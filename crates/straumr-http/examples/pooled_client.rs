use straumr_http::{Client, Config, Request};

#[tokio::main(flavor = "current_thread")]
#[expect(clippy::print_stdout, reason = "show the response body in the example")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "https://example.com/".into());
    let client = Client::try_tokio(Config {
        max_connections_per_host: straumr_http::ConnectionsPerHost::new(4)?,
        ..Config::default()
    })?;
    for _ in 0..2 {
        let response = client.send(Request::get(&url).build()?).await?;
        println!("{}", response.text().await?);
    }
    Ok(())
}
