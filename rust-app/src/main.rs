use openssl::version;
use serde::Serialize;
use uuid::Uuid;

#[derive(Serialize)]
struct Info {
    openssl_version: String,
    random_uuid: String,
}

fn main() {
    let info = Info {
        openssl_version: version::version().to_string(),
        random_uuid: Uuid::new_v4().to_string(),
    };

    println!("{}", serde_json::to_string_pretty(&info).unwrap());
}
