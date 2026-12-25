// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Hostile programs end with an error, quickly, and reach nothing.

mod common;

use std::time::{Duration, Instant};

use common::{Nothing, Recorder};
use gateway_program::{ErrorKind, Limits, Outcome, run};
use serde_json::json;

fn go(program: &str) -> Outcome {
    let limits = Limits {
        wall: Duration::from_secs(5),
        ..Limits::default()
    };
    let started = Instant::now();
    let out = run(program, &json!({}), &limits, &mut Nothing);
    assert!(
        started.elapsed() < Duration::from_secs(12),
        "too slow ({:?}): {program}",
        started.elapsed()
    );
    out
}

fn message(out: &Outcome) -> String {
    out.result.as_ref().unwrap_err().to_string()
}

#[test]
fn a_program_that_never_ends_is_stopped() {
    for program in [
        "while True: pass",
        "x = [0]\nfor i in x: x.append(i)",
        "for i in range(10**15): pass",
        "[i for i in range(10**15)]",
        "def f(): return f()\nwhile True:\n    try: f()\n    except RecursionError: pass",
        "while True:\n    try:\n        while True: pass\n    finally: pass",
        "sum(range(10**12))",
        "10**15 in range(10**16)",
        "print(max(range(10**14)))",
    ] {
        let out = go(program);
        assert_eq!(
            out.result.as_ref().unwrap_err().kind,
            ErrorKind::Limit,
            "{program}"
        );
    }
}

#[test]
fn memory_is_bounded() {
    let limit = Limits::default().memory_bytes;
    for program in [
        "x = 'a' * 10**12",
        "x = [0] * 10**12",
        "x = 'a'\nwhile True: x += x",
        "x = [1]\nwhile True: x = x + x",
        "x = [1]\nwhile True: x += x",
        "x = []\nwhile True: x.append('abcdefgh' * 1000)",
        "d = {}\ni = 0\nwhile True:\n    d[i] = str(i) * 100\n    i += 1",
        "x = list(range(10**9))",
        "x = '{}'.join(['a' * 1000000] * 1000000)",
        "x = ('a' * 1000000).replace('a', 'b' * 1000000)",
        "x = f'{1:1000000000}'",
        "x = 'a'.ljust(10**12)",
        "x = '%1000000000d' % 5",
        "def f(n):\n    y = 'x' * 1000000\n    return f(n + 1) + y\nf(0)",
        "x = []\nwhile True:\n    y = [x]\n    y.append(y)\n    y.append('a' * 100000)\n    x.append(y)",
    ] {
        let out = go(program);
        assert!(out.result.is_err(), "{program}");
        assert!(
            out.stats.peak_memory_bytes <= limit,
            "{program}: {}",
            out.stats.peak_memory_bytes
        );
    }
}

#[test]
fn cycles_made_and_dropped_do_not_fill_the_memory() {
    // Rust's counted pointers do not free a cycle; the run still ends inside
    // its limit, and what it held is released after it.
    let out = go("for i in range(2000):\n    x = [i]\n    x.append(x)\nreturn len(x)");
    assert_eq!(out.result.unwrap(), json!(2));
}

#[test]
fn deep_values_neither_overflow_nor_unfold() {
    for program in [
        "x = []\nfor i in range(300000): x = [x]\nreturn 1",
        "x = {}\nfor i in range(100000): x = {'a': x}\nreturn 1",
        "x = ()\nfor i in range(100000): x = (x,)\ny = None\nreturn 1",
        "x = 1\nfor i in range(100000):\n    x = lambda y=x: y\nreturn 1",
    ] {
        assert_eq!(go(program).result.unwrap(), json!(1), "{program}");
    }
    for program in [
        "x = []\nfor i in range(100000): x = [x]\nreturn x",
        "x = []\nfor i in range(100000): x = [x]\nprint(x)",
        "a = []\nb = []\nfor i in range(100000):\n    a = [a]\n    b = [b]\nreturn a == b",
        "a = ()\nfor i in range(100000): a = (a,)\nreturn {a: 1}",
        // Doubles at each level: 2^50 items if it were written out.
        "x = ['a']\nfor i in range(50): x = [x, x]\nreturn x",
        "x = ['a']\nfor i in range(50): x = [x, x]\nreturn str(x)",
        "import json\nx = ['a']\nfor i in range(50): x = [x, x]\nreturn json.dumps(x)",
        "a = [1]\nb = [1]\nfor i in range(50):\n    a = [a, a]\n    b = [b, b]\nreturn a == b",
        "a = (1,)\nfor i in range(50): a = (a, a)\nreturn {a: 1}",
        "x = []\nx.append(x)\nreturn x",
        "x = {}\nx['a'] = x\nprint(x)",
        "import json\nreturn json.loads('[' * 100000)",
        "import json\nreturn json.loads('[' * 100 + ']' * 100) == 5 or 1/0",
    ] {
        assert!(go(program).result.is_err(), "{program}");
    }
}

#[test]
fn source_that_nests_too_deeply_is_refused() {
    for program in [
        "(".repeat(20_000),
        "[".repeat(20_000),
        "-".repeat(20_000) + "1",
        "not ".repeat(5000) + "1",
        "1".to_owned() + &"+1".repeat(12_000),
        "x".to_owned() + &".a".repeat(12_000),
        "x".to_owned() + &"[0]".repeat(10_000),
        "x".to_owned() + &"()".repeat(12_000),
        "1 if 1 else ".repeat(2500) + "1",
        "lambda: ".repeat(3500) + "1",
        "2**".repeat(9000) + "1",
        "f'{".repeat(5000),
        (0..200)
            .map(|i| " ".repeat(i) + "if 1:\n")
            .collect::<String>(),
        "if 1: pass\n".to_owned() + &"elif 1: pass\n".repeat(2000) + "x = 1/0",
    ] {
        assert!(go(&program).result.is_err(), "{}", &program[..40]);
    }
}

#[test]
fn slow_patterns_do_not_hang() {
    for program in [
        "import re\nre.search('(a+)+$', 'a' * 100000 + 'b')",
        "import re\nre.search('(a|aa)+$', 'a' * 100000 + 'b')",
        "import re\nre.findall('(x+x+)+y', 'x' * 50000)",
        "import re\nre.search('(((a{100}){100}){100}){100}', 'a')",
        "import re\nre.search('a{1000}{1000}', 'a')",
        "import re\nwhile True: re.compile('a{1,500}b' * 3)",
        "import re\nfor i in range(10**9): re.search('.*.*.*x', 'a' * 100000)",
        "import re\nre.search('(' * 5000, 'a')",
    ] {
        let _ = go(program);
    }
}

#[test]
fn nothing_outside_the_run_can_be_reached() {
    for program in [
        "open('/etc/passwd').read()",
        "import os\nos.environ",
        "import sys",
        "import subprocess\nsubprocess.run('id')",
        "import socket",
        "from urllib import request",
        "__import__('os')",
        "eval('1')",
        "exec('x = 1')",
        "globals()",
        "().__class__.__bases__[0].__subclasses__()",
        "(lambda: 0).__globals__",
        "''.format.__self__",
        "'{0.__class__}'.format(1)",
        "type(1).__mro__",
        "import datetime\ndatetime.os",
        "input()",
        "import time\ntime.sleep(100)",
        "import random",
    ] {
        let out = go(program);
        assert_eq!(
            out.result.as_ref().unwrap_err().kind,
            ErrorKind::Exception,
            "{program}"
        );
    }
}

#[test]
fn the_time_is_the_hosts() {
    let limits = Limits {
        now: 1_700_000_000,
        ..Limits::default()
    };
    let program =
        "from datetime import datetime, date\nreturn [str(datetime.now()), str(date.today())]";
    let out = run(program, &json!({}), &limits, &mut Nothing);
    assert_eq!(
        out.result.unwrap(),
        json!(["2023-11-14 22:13:20", "2023-11-14"])
    );
}

#[test]
fn a_limit_cannot_be_caught() {
    let limits = Limits {
        calls: 2,
        ..Limits::default()
    };
    let mut host = Recorder::default();
    let program = "for i in range(9):\n    try:\n        call('a:b', n=i)\n    except Exception:\n        pass\n    except:\n        pass\nreturn 'escaped'";
    let out = run(program, &json!({}), &limits, &mut host);
    assert_eq!(out.result.unwrap_err().kind, ErrorKind::Limit);
    assert_eq!(host.calls.len(), 2);

    let out = run(
        "try:\n    call_all([('a:b', {})] * 3)\nfinally:\n    call('a:b')",
        &json!({}),
        &limits,
        &mut Recorder::default(),
    );
    assert!(message(&out).contains("call limit"), "{out:?}");
    assert_eq!(out.stats.calls, 0);
}

#[test]
fn output_is_cut_not_lost() {
    let limits = Limits {
        output_bytes: 100,
        ..Limits::default()
    };
    let out = run(
        "print('é' * 500)\nprint('more')\nreturn ['é' * 500]",
        &json!({}),
        &limits,
        &mut Nothing,
    );
    assert!(out.stats.truncated);
    assert!(out.printed.len() <= 100);
    assert!(out.result.unwrap().as_str().unwrap().len() <= 100);
}

#[test]
fn numbers_past_their_range_raise() {
    for program in [
        "2 ** 64",
        "9223372036854775807 + 1",
        "-9223372036854775807 - 2",
        "9223372036854775807 * 2",
        "10 ** 10 ** 10",
        "1 << 100",
        "1 << -1",
        "1 >> -1",
        "abs(-9223372036854775807 - 1)",
        "-(-9223372036854775807 - 1)",
        "(-9223372036854775807 - 1) // -1",
        "int(1e300)",
        "int('9' * 50)",
        "round(1e300)",
        "from datetime import date, timedelta\ndate(9999, 12, 31) + timedelta(days=1)",
        "from datetime import timedelta\ntimedelta(days=10**18)",
        "from datetime import date\ndate(10**18, 1, 1)",
        "from datetime import datetime\ndatetime.fromtimestamp(10**18)",
        "range(5)[-9223372036854775807 - 1]",
    ] {
        assert!(go(program).result.is_err(), "{program}");
    }
    // These have an answer; the point is that they do not overflow on the way.
    for program in [
        "(-9223372036854775807 - 1) % -1",
        "'abc'[-9223372036854775807 - 1:9223372036854775807]",
        "[1, 2][::9223372036854775807]",
        "[1, 2][::-9223372036854775807]",
        "len(range(-9223372036854775807, 9223372036854775807, 9223372036854775807))",
        "list(range(9223372036854775800, 9223372036854775807, 5))",
        "list(enumerate([1, 2], 9223372036854775807))",
        "round(5, -9223372036854775807)",
        "round(1.5, -9223372036854775807)",
        "round(1.5, 9223372036854775807)",
        "round(-9223372036854775807, -1)",
        "'abc'.find('b', -9223372036854775807, 9223372036854775807)",
        "x = [1]\nx.insert(-9223372036854775807, 0)\nx.insert(9223372036854775807, 0)",
        "'a b'.split(None, 9223372036854775807)",
        "'a b'.split(' ', 9223372036854775807)",
    ] {
        let _ = go(program);
    }
}
