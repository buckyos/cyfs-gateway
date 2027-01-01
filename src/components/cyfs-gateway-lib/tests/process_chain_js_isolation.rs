//! Non-blocking rendezvous outside the JS worker fixes the interleaving:
//! A saves a handle, B uses the same worker, then A resumes or is dropped.
#[allow(dead_code)]
#[path = "../benches/support/requests.rs"]
mod requests;

use cyfs_gateway_lib::{HttpRequestHeaderMap, HttpResponseHeaderMap, execute_stream_chain};
use cyfs_process_chain::{
    CollectionValue, CommandArgs, CommandResult, Context, ExternalCommand, HookPoint, HookPointEnv,
    ProcessChainLibExecutor, StreamRequest,
};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::{Duration, timeout};

#[derive(Default, Clone)]
struct Pause {
    reached: Arc<Notify>,
    resume: Arc<Notify>,
}

#[async_trait::async_trait]
impl ExternalCommand for Pause {
    fn check(&self, _: &CommandArgs) -> Result<(), String> {
        Ok(())
    }

    async fn exec(
        &self,
        _: &Context,
        _: &[CollectionValue],
        _: &CommandArgs,
    ) -> Result<CommandResult, String> {
        self.reached.notify_one();
        self.resume.notified().await;
        Ok(CommandResult::success())
    }
}

async fn prepare(js: &str, script: &str) -> Result<(ProcessChainLibExecutor, Pause), String> {
    let pause = Pause::default();
    let env = HookPointEnv::new("pause", std::env::temp_dir());
    env.register_external_command("pause_fork", Arc::new(Box::new(pause.clone())))?;
    env.register_js_external_command("probe", js.to_owned())
        .await?;
    let hp = HookPoint::new("js");
    let xml = format!(
        r#"<root><process_chain id="main"><block id="entry"><![CDATA[{script}]]></block></process_chain></root>"#
    );
    hp.load_process_chain_lib("lib", 0, &xml).await?;
    Ok((
        env.link_hook_point(&hp).await?.prepare_exec_lib("lib")?,
        pause,
    ))
}

async fn request(exec: &ProcessChainLibExecutor, host: &str) -> Result<String, String> {
    let fork = exec.fork();
    let mut req = requests::request();
    req.headers_mut().insert("host", host.parse().unwrap());
    let req = HttpRequestHeaderMap::new(req);
    req.register_visitors(fork.global_env()).await?;
    let resp = HttpResponseHeaderMap::new(http::Response::new(requests::request().into_body()));
    resp.register_visitors(fork.global_env()).await?;
    let result = fork.execute_lib().await;
    // Success, bridge error and unwinding the other fork must all leave
    // the host able to reclaim the actual request and response.
    assert_eq!(req.into_request()?.headers()["host"], host);
    assert!(!resp.into_response()?.headers().contains_key("x-foreign"));
    Ok(result?.value_ref().as_str().unwrap().to_owned())
}

const INTERLEAVE: &str = r#"
    if eq $REQ_host "first.example" then
        call probe "save" $REQ $RESP || reject;
        call pause_fork;
        call probe "resume" $REQ $RESP || reject;
    else
        call probe "other" $REQ $RESP || reject;
    end
    return --from lib "ok";
"#;

async fn overlap(js: &str) -> Result<Result<String, String>, String> {
    let (exec, pause) = prepare(js, INTERLEAVE).await?;
    let other = async {
        pause.reached.notified().await;
        let result = request(&exec, "second.example").await;
        pause.resume.notify_one();
        Ok::<_, String>(result)
    };
    let (first, second) = timeout(Duration::from_secs(5), async {
        tokio::try_join!(request(&exec, "first.example"), other)
    })
    .await
    .expect("first fork did not reach pause")?;
    assert_eq!(first, "ok");
    Ok(second)
}

#[tokio::test]
async fn overlapping_forks_reject_foreign_reads_writes_and_aliases() -> Result<(), String> {
    let other = overlap(
        r#"
        let saved, env, req, resp;
        function expired(f) {
            try { f(); return false; }
            catch (e) { if (!String(e).includes("expired")) throw e; return true; }
        }
        function probe(ctx, phase, currentReq, currentResp) {
            if (phase === "save") {
                saved = ctx; env = ctx.env(); req = currentReq; resp = currentResp;
                return env.get("REQ_host") === "first.example" &&
                       req.get("host") === "first.example";
            }
            if (phase === "resume") {
                return saved.env().get("REQ_host") === "first.example" &&
                       env.get("REQ_host") === "first.example" &&
                       req.get("host") === "first.example" &&
                       !resp.contains_key("x-foreign");
            }
            if (currentReq.get("host") !== "second.example") return false;
            return [
                () => saved.env(),
                () => env.get("REQ_host"),
                () => env.set("x", "bad"),
                () => env.create("x", "bad"),
                () => env.remove("REQ"),
                () => req.get("host"),
                () => req.contains_key("host"),
                () => req.insert("host", "bad"),
                () => req.insert_new("x", "bad"),
                () => req.remove("host"),
                () => resp.insert("x-foreign", "bad"),
                () => ctx.env().set("alias", req),
                () => new MapCollection().insert("alias", req)
            ].every(expired);
        }"#,
    )
    .await?;
    assert_eq!(other?, "ok");
    Ok(())
}

#[tokio::test]
async fn structured_result_cannot_return_another_live_requests_map() -> Result<(), String> {
    let err = overlap(
        r#"
        let saved;
        function probe(ctx, phase, req, resp) {
            if (phase === "save") saved = req;
            if (phase === "other") return {state: true, get result() {return saved;}};
            return req.get("host") === "first.example";
        }"#,
    )
    .await?
    .unwrap_err();
    assert!(err.contains("Request map expired"), "{err}");
    Ok(())
}

fn stream(addr: &str) -> (StreamRequest, tokio::io::DuplexStream) {
    let (a, b) = tokio::io::duplex(128);
    (StreamRequest::new(Box::new(a), addr.parse().unwrap()), b)
}

async fn expect_eof(mut peer: tokio::io::DuplexStream) {
    let n = timeout(Duration::from_secs(1), peer.read(&mut [0u8])).await;
    assert_eq!(n.expect("stream retained by JS").unwrap(), 0);
}

#[tokio::test]
async fn stream_handles_expire_and_successful_handoff_is_writable() -> Result<(), String> {
    let (exec, _) = prepare(
        r#"
        let old = [];
        function probe(ctx, map, direct) {
            for (const handle of old) {
                try { handle.get("source_ip"); return false; }
                catch (e) { if (!String(e).includes("expired")) throw e; }
            }
            old = [map, map.get("ext"), direct, ctx.env().get("REQ.ext")];
            return old.every(handle => handle.get("source_ip") === map.get("source_ip"));
        }"#,
        r#"call probe $REQ $REQ.ext && return --from lib "ok"; return --from lib "visible";"#,
    )
    .await?;
    for addr in ["192.0.2.1:9010", "192.0.2.2:9011"] {
        let (mut req, mut peer) = stream(addr);
        let ext = cyfs_process_chain::MemoryMapCollection::new_ref();
        ext.insert(
            "source_ip",
            CollectionValue::String(req.source_addr.unwrap().ip().to_string()),
        )
        .await?;
        req.ext = Some(ext.clone());
        let (ret, mut socket) = execute_stream_chain(exec.fork(), req).await.unwrap();
        assert_eq!(ret.value_ref().as_str(), Some("ok"));
        socket.write_all(b"x").await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), b'x');
        drop(socket);
        expect_eof(peer).await;
    }
    Ok(())
}

#[tokio::test]
async fn exception_or_cancellation_releases_stream_while_js_worker_lives() -> Result<(), String> {
    let (exec, pause) = prepare(
        r#"
        let saved;
        function probe(ctx, req) {
            saved = req;
            if (req.get("source_ip") === "192.0.2.1") throw new Error("expected failure");
            return true;
        }"#,
        "call probe $REQ; call pause_fork;",
    )
    .await?;
    for _ in 0..3 {
        let (req, peer) = stream("192.0.2.1:9010");
        let error = execute_stream_chain(exec.fork(), req)
            .await
            .err()
            .expect("JS must throw");
        assert!(format!("{error:?}").contains("Failed to call function probe"));
        expect_eof(peer).await;
    }
    let (req, peer) = stream("192.0.2.2:9011");
    timeout(Duration::from_secs(5), async {
        tokio::select! {
            _ = pause.reached.notified() => (),
            _ = execute_stream_chain(exec.fork(), req) => panic!("expected paused fork"),
        }
    })
    .await
    .unwrap();
    expect_eof(peer).await;
    Ok(())
}

#[tokio::test]
async fn local_alias_is_usable_but_request_handles_cannot_escape_into_owned_maps()
-> Result<(), String> {
    let (exec, _) = prepare(
        r#"
        const owned = new MapCollection();
        function probe(ctx, req, outer) {
            const env = ctx.env();
            if (!env.create("alias", req, "block")) return false;
            if (env.get("alias").get("host") !== req.get("host")) return false;
            if (!env.create("store", owned, "block")) return false;
            for (const write of [
                () => owned.insert("req", req),
                () => owned.insert_new("req", outer),
                () => env.set("store.req", req, "block"),
                () => env.create("store.req", outer, "block")
            ]) {
                try { write(); return false; }
                catch (e) { if (!String(e).includes("Cannot store a request map")) throw e; }
            }
            const previous = owned.insert("copied", req.get("host"));
            return !owned.contains_key("req") &&
                   (req.get("host") === "a.example" ? previous == null : previous === "a.example");
        }"#,
        r#"call probe $REQ {req: $REQ} && return --from lib "ok"; return --from lib "wrong";"#,
    )
    .await?;
    for host in ["a.example", "b.example"] {
        assert_eq!(request(&exec, host).await?, "ok");
    }
    Ok(())
}

#[tokio::test]
async fn returned_chain_keeps_only_explicit_access_to_the_same_requests_global()
-> Result<(), String> {
    let env = HookPointEnv::new("invoke", std::env::temp_dir());
    env.register_js_external_command(
        "probe",
        r#"
        let caller, child;
        function probe(ctx, phase) {
            const here = ctx.env();
            if (phase === "enter") {
                caller = here;
                return here.create("name", "caller", "chain");
            }
            if (phase === "child") {
                child = here;
                return here.create("name", "child", "chain") &&
                       caller.get("name") === "caller" && child.get("name") === "child";
            }
            for (const op of [
                () => child.get("name"),
                () => child.get("name", "chain"),
                () => child.set("name", "wrong", "chain"),
                () => child.remove("name", "chain")
            ]) {
                try { op(); return false; }
                catch (e) { if (!String(e).includes("expired")) throw e; }
            }
            return child.get("REQ", "global").get("host") === here.get("REQ_host") &&
                   caller.get("name") === "caller";
        }"#
        .into(),
    )
    .await?;
    let hook = HookPoint::new("invoke");
    hook.load_process_chain_lib(
        "lib",
        0,
        r#"<root>
           <process_chain id="main"><block id="entry"><![CDATA[
              call probe "enter" || reject;
              invoke --chain nested;
              call probe "resume" && return --from lib "ok";
              return --from lib "wrong";
           ]]></block></process_chain>
           <process_chain id="nested"><block id="inner"><![CDATA[
              call probe "child" || reject;
              return --from chain "done";
           ]]></block></process_chain>
        </root>"#,
    )
    .await?;
    let exec = env.link_hook_point(&hook).await?.prepare_exec_lib("lib")?;
    for host in ["one.example", "two.example"] {
        assert_eq!(request(&exec, host).await?, "ok");
    }
    Ok(())
}
