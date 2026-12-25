// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a program can do with tools, its inputs and its result.

mod common;

use std::time::Duration;

use common::{Nothing, Recorder};
use gateway_program::{ErrorKind, Host, Limits, Stop, ToolCall, check, run};
use serde_json::{Value, json};

fn value(program: &str, args: &Value) -> Value {
    let out = run(program, args, &Limits::default(), &mut Recorder::default());
    out.result.unwrap_or_else(|e| panic!("{program}: {e}"))
}

#[test]
fn a_call_takes_a_dict_or_keywords() {
    let want = json!({"tool": "hn:item", "got": {"id": 5, "deep": [1, null]}});
    for program in [
        "return call('hn:item', id=5, deep=[1, None])",
        "return call('hn:item', {'id': 5, 'deep': [1, None]})",
        "return call('hn:item', {'id': 1, 'deep': [1, None]}, id=5)",
        "return call_all([('hn:item', {'id': 5, 'deep': [1, None]})])[0]",
        "return call_all([{'tool': 'hn:item', 'arguments': {'id': 5, 'deep': [1, None]}}])[0]",
    ] {
        assert_eq!(value(program, &json!({})), want, "{program}");
    }
}

#[test]
fn call_all_is_one_batch_in_order() {
    let mut host = Recorder::default();
    let program = "rows = call_all([('a:b', {'n': n}) for n in range(5)])\nreturn [r['got']['n'] for r in rows]";
    let out = run(program, &json!({}), &Limits::default(), &mut host);
    assert_eq!(out.result.unwrap(), json!([0, 1, 2, 3, 4]));
    assert_eq!((host.batches, out.stats.calls), (1, 5));
}

#[test]
fn a_failed_call_can_be_caught() {
    let program = "try:\n    call('bad:tool')\nexcept ToolError as e:\n    return str(e)";
    assert_eq!(
        value(program, &json!({})),
        json!("bad:tool failed: it broke")
    );
    let program = "r = call_all([('bad:tool', {}), ('a:b', {})], return_errors=True)\nreturn ['error' in x for x in r]";
    assert_eq!(value(program, &json!({})), json!([true, false]));
    let out = run(
        "x = 1\ncall('bad:tool')",
        &json!({}),
        &Limits::default(),
        &mut Recorder::default(),
    );
    let error = out.result.unwrap_err();
    assert_eq!((error.kind, error.line), (ErrorKind::Exception, Some(2)));
    assert_eq!(out.stats.failed_calls, 1);
}

#[test]
fn the_result_is_returned_or_left_last() {
    let args = json!({"n": 2, "names": ["a"]});
    for program in [
        "return args['n'] + 1",
        "args['n'] + 1",
        "result = args['n'] + 1",
        "x = args['n']\ndef f(): return x + 1\nf()",
    ] {
        assert_eq!(value(program, &args), json!(3), "{program}");
    }
    assert_eq!(value("x = 1", &args), Value::Null);
    assert_eq!(value("print('hi')", &args), Value::Null);
}

#[test]
fn a_stop_from_the_host_is_final() {
    struct Stops;
    impl Host for Stops {
        fn call(
            &mut self,
            _: Vec<ToolCall>,
            _: Duration,
        ) -> Result<Vec<Result<Value, String>>, Stop> {
            Err(Stop("needs a person".to_owned()))
        }
    }
    let program = "try:\n    call('a:b')\nexcept:\n    pass\nreturn 1";
    let error = run(program, &json!({}), &Limits::default(), &mut Stops)
        .result
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::Stopped);
    assert!(error.message.contains("needs a person"));
}

#[test]
fn errors_say_what_to_do() {
    for (program, hint) in [
        ("x = {'city': 'Oslo'}\nx.city", "use [\"city\"]"),
        ("x = {'city': 'Oslo'}\nx['town']", "the keys are: city"),
        ("x = [{'a': 1}]\nx['a']", "take one item first"),
        ("import requests", "Use call()"),
        ("open('x')", "not available"),
        ("class A: pass", "class"),
        ("x = (1,\ny = 2", "line"),
        ("call({'a': 1})", "server:tool"),
        ("'a' + 1", "f-string"),
    ] {
        let out = run(program, &json!({}), &Limits::default(), &mut Nothing);
        let error = out.result.unwrap_err().to_string();
        assert!(error.contains(hint), "{program}: {error}");
    }
}

#[test]
fn a_program_can_be_checked_without_running() {
    assert!(check("call('a:b')").is_ok());
    assert_eq!(check("x = = 1").unwrap_err().kind, ErrorKind::Syntax);
}

#[test]
fn the_same_answers_give_the_same_calls() {
    let program = "out = []\nseen = set()\nfor n in {3, 1, 2} | {9, 8}:\n    out.append(call('a:b', n=n, k={'z': 1, 'a': 2}))\nfor k in set(['q', 'w', 'e']): call('c:d', k=k)\nreturn out";
    let mut runs = Vec::new();
    for _ in 0..3 {
        let mut host = Recorder::default();
        run(program, &json!({}), &Limits::default(), &mut host)
            .result
            .unwrap();
        runs.push(host.calls);
    }
    assert!(runs.windows(2).all(|w| w[0] == w[1]));
}
