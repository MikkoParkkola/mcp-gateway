# Published eMudhra test certificates

Source: https://emudhra.we-have-a-problem.com

- `chains/`: what 16 test servers of that site send, one file per host name. Each server certificate was issued with a leaked authority key.
- `roots.pem`, `issuing-roots.pem`: the roots above the leaked authorities.

Public certificates only; there are no private keys here. They are third-party material, so the gateway's own licence does not cover them.
