//! Read-only native notification test peer. Input is bounded JSON lines:
//! `{"generation":1,"scripts":["<public script hex>"]}`, or `null` to retire.
//! The endpoint is an explicit argument; no default provider is contacted.
//! Output contains transport state only, never scripts, keys or server payloads.

#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use bitcoin::{Network, ScriptBuf};
    use std::io::{BufRead, Read, Write};
    use zinc_core::electrum_notifications::{
        NotificationEndpoint, NotificationOwner, WatchRequest, WatchScope,
    };

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        generation: u64,
        scripts: Vec<String>,
    }
    let endpoint =
        NotificationEndpoint::parse(&std::env::args().nth(1).ok_or("endpoint required")?)?;
    let runtime = tokio::runtime::Runtime::new()?;
    let _entered = runtime.enter();
    let owner = NotificationOwner::start()?;
    let mut states = owner.subscribe();
    let output = runtime.spawn(async move {
        let mut previous = None;
        loop {
            let state = states.borrow_and_update().clone();
            if previous.as_ref() != Some(&state) {
                let mut stdout = std::io::stdout().lock();
                serde_json::to_writer(&mut stdout, &state).expect("state output");
                writeln!(stdout).expect("state newline");
                stdout.flush().expect("state flush");
                previous = Some(state);
            }
            if states.changed().await.is_err() {
                break;
            }
        }
    });
    let mut stdin = std::io::stdin().lock();
    loop {
        let mut line = Vec::new();
        let read = (&mut stdin).take(65_537).read_until(b'\n', &mut line)?;
        if read == 0 {
            break;
        }
        if line.len() > 65_536 || line.last() != Some(&b'\n') {
            return Err("input bound exceeded".into());
        }
        let input: Option<Input> = serde_json::from_slice(&line)?;
        owner.replace(match input {
            None => None,
            Some(input) => {
                if input.scripts.len() > 4096 {
                    return Err("scope bound exceeded".into());
                }
                let scripts = input
                    .scripts
                    .into_iter()
                    .map(|script| ScriptBuf::from_hex(&script))
                    .collect::<Result<Vec<_>, _>>()?;
                Some(WatchRequest {
                    endpoint: endpoint.clone(),
                    scope: WatchScope::from_scripts(input.generation, Network::Regtest, scripts)?,
                })
            }
        });
    }
    drop(owner);
    runtime.block_on(output)?;
    Ok(())
}
