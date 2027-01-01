//! Portable PAC source, including top-level execution and two calls sharing one heap.
use crate::text::text;
use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_proxy::{PacScript, ScriptFailure};

fn run(data: &[u8], marks: &mut Marks) {
    let answers = match PacScript::exercise(text(data)) {
        Ok(answers) => answers,
        Err((error, heap)) => {
            if heap {
                // A caught host shortage takes precedence during loading.
                assert!(matches!(
                    error,
                    ScriptFailure::ExecutionLimit | ScriptFailure::Inconclusive
                ));
                marks.reached("load heap");
            } else if matches!(error, ScriptFailure::DoesNotLoad { at: Some(_) }) {
                marks.reached("rejected");
            }
            return;
        }
    };
    marks.reached("loaded");
    let mut refused = false;
    for answer in answers {
        match answer {
            Ok(s) => {
                assert!(s.encode_utf16().count() <= 65536);
                marks.reached("answered");
                if refused {
                    marks.reached("recovered");
                }
            }
            Err((error, true)) => {
                assert!(matches!(error, ScriptFailure::ExecutionLimit));
                refused = true;
                marks.reached("call heap");
            }
            Err((ScriptFailure::Threw { .. }, false)) => marks.reached("threw"),
            Err((ScriptFailure::ExecutionLimit, false)) => marks.reached("execution limit"),
            Err((ScriptFailure::NotText | ScriptFailure::Shortage(_), false)) => {}
            Err((error, false)) => panic!("unexpected interpreter failure {error:?}"),
        }
    }
}

fn seeds() -> Vec<Seed> {
    vec![
        Seed::new(
            "incomplete",
            b"function FindProxyForURL(url,host){return (",
            &[],
        ),
        Seed::new(
            "unexpected brace",
            b"function FindProxyForURL(url,host){return (}",
            &["rejected"],
        ),
        Seed::new(
            "host predicate",
            b"function FindProxyForURL(url,host){
                if(shExpMatch(host,'a.*')) return 'DIRECT';
                return 'PROXY p:80';
            }",
            &["loaded", "answered"],
        ),
        Seed::new("syntax storage", "var x=1;".repeat(500), &["load heap"]),
        Seed::new(
            "initialization",
            b"var x='x'.repeat(65536); function FindProxyForURL(){return 'DIRECT';}",
            &["load heap"],
        ),
        Seed::new(
            "retained",
            b"var kept=[];
            function FindProxyForURL(){
                kept.push('x'.repeat(35000));
                return String(kept.length);
            }",
            &["loaded", "answered", "call heap"],
        ),
        Seed::new(
            "temporary cycle",
            b"function FindProxyForURL(url,host){
                if(host==='a.example'){
                    var a=[]; a.push(a); a.push('x'.repeat(65536));
                }
                return 'DIRECT';
            }",
            &["loaded", "call heap", "answered", "recovered"],
        ),
        Seed::new(
            "exception",
            b"function FindProxyForURL(){throw 'error';}",
            &["loaded", "threw"],
        ),
        Seed::new(
            "work",
            b"function FindProxyForURL(){while(true){}}",
            &["loaded", "execution limit"],
        ),
    ]
}

pub const TARGETS: &[Target] = &[Target {
    name: "pac_script",
    run,
    words: &[
        b"function FindProxyForURL(url,host){",
        b"return ",
        b"'DIRECT'",
        b"var ",
        b"if(",
        b"host",
        b"url",
        b".repeat(",
        b".push(",
        b"shExpMatch(",
        b"65536",
        b"[]",
        b"{}",
        b");",
        b";}",
    ],
    seeds,
    mutate: None,
}];
