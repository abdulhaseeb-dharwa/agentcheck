//! Call the example server as the signed demo agent and print the answer.
#![allow(clippy::print_stdout)]

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::args().nth(1);
    let url = url.as_deref().unwrap_or("http://127.0.0.1:3000/rooms");
    let res = agentvetted_example_axum::demo_client()?
        .get(url)
        .send()
        .await?;
    println!("{}", res.status());
    println!("{}", res.text().await?);
    Ok(())
}
