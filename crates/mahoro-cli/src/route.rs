use mahoro_core::tunnel::{ConfigTest, TestProgress};

use super::{Flags, Settings};

const USAGE: &str = "usage: mahoro route test [-d HOME] [-f FILE] '{\"host\":\"example.org\",\"port\":443,\"explain\":true}'";

pub(super) fn run(args: &[String]) -> Result<(), (u8, String)> {
    if matches!(args, [help] if help == "--help") {
        println!("{USAGE}");
        return Ok(());
    }
    let [operation, options @ .., request] = args else {
        return Err((2, USAGE.into()));
    };
    let (pairs, remainder) = options.as_chunks::<2>();
    if operation != "test"
        || !remainder.is_empty()
        || !pairs
            .iter()
            .all(|[flag, value]| matches!(flag.as_str(), "-d" | "-f") && value != "-")
    {
        return Err((2, USAGE.into()));
    }
    let flags = Flags::parse(options).map_err(|_| (2, USAGE.into()))?;
    let settings = Settings::new(flags, || unreachable!()).map_err(|e| (1, e))?;
    let bytes = settings
        .source
        .read()
        .map_err(|_| (1, "cannot read routing configuration".into()))?;
    let mut progress = TestProgress::default();
    let test = ConfigTest::parse(&bytes, &settings.home, &mut progress)
        .map_err(|_| (1, "invalid configuration; run mahoro -t".into()))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| (1, e.to_string()))?;
    runtime.block_on(async {
        let tunnel = test
            .build(&settings.home, &mut progress)
            .map_err(|_| (1, "cannot build local routing table; run mahoro -t".into()))?;
        tunnel
            .load_preview_providers()
            .await
            .map_err(|e| (1, e.into()))?;
        let prediction = tunnel
            .predict(request.as_bytes())
            .await
            .map_err(|e| (2, e.into()))?;
        println!(
            "{}",
            serde_json::to_string(&prediction).map_err(|e| (1, e.to_string()))?
        );
        Ok(())
    })
}
