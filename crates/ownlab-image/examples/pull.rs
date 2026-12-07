//! Developer tool: pull an image and/or build an initramfs.
//!
//! ```sh
//! cargo run -p ownlab-image --example pull -- <store-dir> <image-ref>
//! cargo run -p ownlab-image --example pull -- initrd <out> <init-binary> <modules-dir>
//! ```

use ownlab_image::{ImageStore, Tools};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("initrd") {
        ownlab_image::initrd::build(args[1].as_ref(), args[2].as_ref(), Some(args[3].as_ref()))?;
        return Ok(());
    }
    let store = ImageStore::new(
        &args[0],
        Tools {
            mkfs_erofs: "mkfs.erofs".into(),
            qemu_img: "qemu-img".into(),
        },
    );
    let image = store.pull_container(&args[1]).await?;
    println!("{}", serde_json::to_string_pretty(&image)?);
    Ok(())
}
