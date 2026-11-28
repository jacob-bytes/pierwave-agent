//! 给发布清单签名：`pierwave-sign <私钥 base64> <清单> <签名输出>`。
//!
//! 与主控的 `sign-release` 使用同一份 `common::release`，公钥也一致；
//! 拆仓后不再需要构建主控二进制来签名。

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let secret = args
        .next()
        .or_else(|| std::env::var("PIERWAVE_RELEASE_SIGNING_KEY").ok())
        .ok_or_else(|| anyhow::anyhow!("缺少签名私钥：参数或 PIERWAVE_RELEASE_SIGNING_KEY"))?;
    let manifest_path = args.next().ok_or_else(|| anyhow::anyhow!("缺少清单路径"))?;
    let out_path = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("缺少签名输出路径"))?;
    let manifest = std::fs::read_to_string(&manifest_path)?;
    let signature = pierwave_common::release::sign_manifest(&secret, &manifest)?;
    std::fs::write(&out_path, format!("{signature}\n"))?;
    eprintln!("signature written to {out_path}");
    Ok(())
}
