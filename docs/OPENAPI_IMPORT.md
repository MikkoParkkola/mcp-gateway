# OpenAPI Import

Give the gateway an API's own description and get its operations as tools. There is no code to write:

- **One operation, one tool**, in a YAML file you can read and change.
- **The sign-in is set up for you.** The tool sends the key, token or cookie the document asks for, in the right place. You only set the variable the file names.
- **You see what could not become a tool.** The import counts these operations by reason and names up to five for each; the log names all of them.
- **Your files are safe.** An import never replaces a file.
- **Tools that can change data start switched off**, until you [switch them on](#tools-that-change-data).

It reads OpenAPI 3.0, OpenAPI 3.1 and Swagger 2.0, as YAML or JSON. The file extension does not matter.

## Quick Start

```bash
# 1. Import a file, or an API by its web address
mcp-gateway cap import petstore.yaml
mcp-gateway cap import-url https://api.example.com

# 2. See which tools still need a key, and which variable to set
mcp-gateway cap list

# 3. Try one
mcp-gateway cap test capabilities/showpetbyid.yaml --args '{"petId": "123"}'

# 4. Serve them
mcp-gateway -c gateway.yaml
```

The first line prints:

```
  ✅ createpets.yaml.off
  ✅ listpets.yaml
  ✅ showpetbyid.yaml

Imported 3 tools from petstore.yaml into capabilities/. Review before loading.
Access: read only. 1 tool can change data and is off: createpets
To switch it on: mcp-gateway cap access swagger_petstore read-write
```

The web UI imports too, with a preview first.

### Options

| Option | Commands | What it does |
|---|---|---|
| `-o, --output <DIR>` | both | Where the files go. The default is `capabilities`; a missing folder is created |
| `-p, --prefix <PREFIX>` | both | Goes before every tool name, so that two APIs do not clash. It is cleaned like a name: `my-api` gives `my_api_...` |
| `--access <ACCESS>` | both | `read-only` (the default) or `read-write`, see [Tools That Change Data](#tools-that-change-data) |
| `--auth-key <KEY>` | `cap import` | Your own credential reference, such as `env:MY_API_TOKEN`, see [Sign-in](#sign-in) |
| `--auth <KEY>` | `cap import-url` | The credential for fetching the document itself |
| `--max-endpoints <N>` | `cap import-url` | Writes at most this many tools, the best described first, and says how many it left out. Without it, every operation |
| `--dry-run` | `cap import-url` | Shows what would be written |
| `--cost-per-call <USD>` | `cap import-url` | Written into each file |

## Tools That Change Data

An imported API is read only until you say otherwise. A tool that can change data is saved as `NAME.yaml.off`, which no gateway loads. A tool that only reads is on at once.

```bash
# Show your imports: name, address, setting, tools on and off
mcp-gateway cap access

# Switch all tools of one API on, and the changing ones off again
mcp-gateway cap access swagger_petstore read-write
mcp-gateway cap access swagger_petstore read-only

# Or switch them on at the import
mcp-gateway cap import petstore.yaml --access read-write
```

The name comes from the document's title, or else from its host. In the web UI you find the same choice on the import form and on the capabilities page.

- **What counts as reading:** GET, HEAD, OPTIONS and QUERY, and GraphQL queries. A GraphQL file from an older version that calls a mutation a query counts as reading too, because the older import trusted the document.
- **The gateway goes by the method, not by what the API does.** A GET that changes something at the API is on: rename its file to `NAME.yaml.off`. A POST that only searches is off: set `read_only: true` under `metadata` in its file, then switch it on as below. Its answers may then be cached; to prevent that, add the cache part shown under [The Tool File](#the-tool-file), with `strategy: none`.
- **One single tool:** rename its file from `NAME.yaml.off` to `NAME.yaml`. The gateway checks it when it loads it.
- **With a [lock for capability files](whats-new-4.0.md)**, the list of the files you approved, an approved file that you edit by hand is held back until you approve it again.
- **`read-write` switches on every tool of that API that is off**, also one that only reads and that you had turned off by hand.
- **Files from before this setting** name no import and stay as they are. `cap access` counts them, and says how many can change data and are on. It cannot switch them: to make such an API read only, delete its files and import the document again. Keep a copy of files you edited; the import does not know your changes.
- **Two imports with one name:** when the addresses differ, nothing is switched, and you see the folder of each. Name one with `--directory`. When one import is in `capabilities` and the other in a folder below it, that reaches only the lower one: import the upper one again with `--prefix`, or move the files.
- **Two documents with the same title and the same server**, or with no server address, count as one import. `--prefix` keeps their tools apart.
- **Folders that are not looked into:** a hidden one that a link leads to, one more than 16 levels down, and one that cannot be read. `cap access` names them. A switch to read only then exits with 1, because a tool in there may still be on.
- **One account for both:** run the import under the account that the gateway runs as. An import and a switch leave a small file, `.import.lock`, in the folder and in each folder below it, which only the account that made it can open. They wait there for each other. An import that is refused can leave a new, empty folder with that file. If an import says that this file could not be locked, another account made it: remove it while no import runs, and import again.
- **A file that is not valid YAML:** nobody can tell which API it belongs to, so each switch names it and exits with 1. Repair or remove it, and run the switch again.
- **Another gateway:** `cap import` to a gateway from before this setting imports nothing and says so.

## What Does Not Work, and What to Do

Every line below is about one operation, unless it says otherwise. The other operations still become tools.

| Situation | What you see | What to do |
|---|---|---|
| A tool file of that name exists, on or off | The file is kept, and the import names the tool. `cap import` then exits 1 | To refresh an API, remove its files and import again. Keep a copy of files you edited |
| The document does not say where the API is | The import is refused, and the message says why | Write the whole address in `servers` (`host` in Swagger 2), or import by web address |
| It needs a sign-in the gateway cannot do, such as digest or a client certificate | Skipped: "it asks for a sign-in that is not supported" | Nothing yet |
| It needs Amazon's request signing, and the gateway cannot sign it: S3, a server that is not Amazon's, an address without a region, a service the document does not name, or a second sign-in the gateway cannot do | Skipped, with that reason | Nothing yet for S3. For a missing region, give the address in `servers` a variable `{region}` with your region as its default, and import again |
| It uploads several files in one field | Skipped: "it uploads several files in one field" | Nothing yet. One file per field works, as base64 text |
| It needs a body with a method that has none, such as GET | Skipped: "it needs a body, and the gateway sends no body with this method" | Nothing yet. An optional body is left out |
| Its body is a file, or an object in a format such as XML | Skipped: "its body is in a format the gateway cannot write" | Nothing yet. Plain text works, and so does JSON |
| It uploads a file, and its body is one of several forms (`oneOf`) | Skipped: "it uploads a file, and its body has no fixed fields" | Nothing yet |
| It wants a list with spaces, tabs or `\|` between the entries | Skipped: "a list in it is written in a way that is not supported" | Nothing yet |
| It wants a list or an object in the path, a header or a cookie, or an object in the query that is not `deepObject` | Skipped: "a parameter of it is written in a way that is not supported" | Nothing yet |
| An input of it is defined in another file | Skipped: "the reference of one of its parameters leads nowhere" | Write the definition into the document and import again |
| The document has a fault: an operation that cannot be read, a parameter that is not there, a `{name}` in the path that nothing describes | Skipped, with the fault | Correct the document and import again |
| One of its texts reads like an instruction to the AI model, or names a file that usually holds secrets, such as `.env` | Skipped: "the gateway would not load its file (CAP-016)" | Read the text in the document. If it is harmless, reword it in your own copy and import that copy. If you are not sure, leave the operation out |
| The gateway would not load its file for another reason | Skipped: "the gateway would not load its file", mostly with another code | Nothing yet |
| The document is so large that its parts would fill too much memory | The import is refused: "its items would take over 640 MiB of memory; split it into smaller files" | Make a copy for each part of the API you need. Each copy needs the `servers` and `components` its operations use |
| The tool has a name the gateway's security policy blocks, such as `executecommand` | The tool is there, but a call is refused: "is blocked by security policy" | That is on purpose, because such tools can do great harm. To allow this one, add `SERVER:TOOL` to `allow` under `security.tool_policy`. The message names both |
| `servers`, `security` or `securitySchemes` cannot be read | The import is refused | Correct the document and import again |
| The document is neither OpenAPI 3 nor Swagger 2, or says it is both | The import is refused | Convert it to OpenAPI 3, or remove the wrong version line |
| The document describes the answer in Swagger 2, or with a `$ref` | The tool works, but does not tell the client what its answer looks like | Nothing yet |
| OpenAPI 3.1 puts other fields beside the `$ref` of an input, such as `maxLength` | The tool does not have them | Nothing yet. The service still checks the value |
| A `default` or an `enum` holds data with a field called `$ref` | That field is read as a reference and replaced | Correct the value in the tool file |
| It has a server of its own, and you gave `--auth-key` | Skipped: your key is only sent to the document's server | Import again without `--auth-key` |
| The document describes a field and forbids it at the same time: `additionalProperties: false` beside an `allOf` that brings the fields | The tool is there, but a correct call is refused with "unknown parameter" | Delete that `additionalProperties: false` in the tool file |
| Its input is very large, over 2,000 values | "a shortened input", with the tool's name | Usually nothing. Parts the caller can leave out go first; a part left out takes any value |
| It registers an address with another service | The import says that only an admin key can call it | If it registers nothing and only looks like it, for example a setting for a subscription: put `registers_external_callback: false` under `metadata` in its file. See [Capabilities that register an address](DEPLOYMENT.md#capabilities-that-register-an-address-with-a-third-party) |
| The answer carries a live credential, such as a new token | The call is made, and the whole answer is withheld | Make that call outside the gateway |
| The API returns its results in pages | One call gives one page | Ask for the next page with the API's own inputs |

`cap import`, `cap import-url`, `import apply` and the web preview list what was skipped; `cap discover` names it only in the log. When nothing was imported and something was skipped, the three commands exit with 1.

## Sign-in

Each tool gets the sign-in its operation asks for, or else the document's:

| The document | The tool |
|--------------|----------|
| Has a `security` list | Sends that key. Of several ways it takes a bearer token first, then an API key, OAuth, basic, OpenID Connect and last Amazon's signing; the import names the one it took. Where there is only one, it names the variable to set |
| Asks for Amazon's request signing (`awsSigv4`) | Signs each call as Amazon's guide asks; this has not been tried against Amazon itself yet. For the variable `NAME` in its file, set `NAME_ACCESS_KEY_ID` and `NAME_SECRET_ACCESS_KEY`, and `NAME_SESSION_TOKEN` for a key that expires |
| Needs several keys together | Sends all of them, each from its own variable. It is off until all are set |
| Needs two OAuth sign-ins together that name the same sign-in address, as in Google's documents | Sends one token for both; `scopes` in its file lists what the token must allow |
| Has `security: []`, or a `security` only on other operations | Sends no key |
| Has `{}` beside other ways: the sign-in is optional | Sends no key, and the import says how to add one |
| Declares sign-ins and never says where they are used | Sends the first one the gateway can do, and the import says so |

A key is named after the host and the scheme, for example `env:API_GITHUB_COM__BEARERAUTH_TOKEN`. The name gets 16 more characters at the end when the host alone does not tell the address apart: a port, plain `http`, an IP address or a hyphen in the host.

Two APIs on one host whose documents use the same name for the sign-in get the same variable. Give each its own with `--auth-key`.

With `--auth-key env:MY_API_TOKEN` your key takes the place of the generated name. The import says "The key goes to" and the host; check that it is the API you mean. Where it goes in the call, a header, the query or a cookie, still comes from the document. A tool that needs no sign-in stays without it, and a tool that needs several keys keeps its own names; the import lists both. When the document declares no sign-in at all, every tool sends your key as a bearer token.

## The Server Address

The tools call the first server the operation names, or else its path, or else the document:

| The document says | The tools call |
|---|---|
| A whole address | That address. A `/` at its end is dropped when the path starts with one |
| `http` first, and the same address with `https` later in the list | The `https` one |
| `http` only, and the tool sends a key | The same address with `https`, because a key never goes over plain `http`. A tool without a key, and an address on this machine such as `127.0.0.1`, keep `http` |
| `https://{region}.example.com` with a default for `region` | The address with the default filled in. A default that would change the written part of the host is refused |
| `https://{region}.example.com` without a default | Nothing: it is refused |
| `/v1`, an empty `servers`, or none | The host the document was fetched from. From a file or pasted text it is refused, because nobody knows the host |
| `//api.example.com` | That host, with the scheme the document was fetched with, otherwise `https` |
| Swagger 2 `schemes`, `host`, `basePath` | The three put together, with `https` when `schemes` offers it |

The import names each server its tools call, up to five of single operations. What it filled in, chose or joined stands behind the address. Check that, because a default can be a stand-in:

```
Server: https://us-east-1.example.com (region = "us-east-1"; https instead of http)
```

To import a document by its own address, use `cap import https://api.example.com/openapi.json`. `cap import-url` takes the address of the API instead and looks for the document there. If you fetch the document from a mirror or a catalogue and it names no host of its own, its tools call the mirror. Save it as a file then, and write the API's address in `servers`.

Also refused are an address with a query or a fragment, and a path that would send calls to another host. When the web address of a document redirects to another host, or from `https` to `http`, a document that needs its host is refused, and the message names the other address. A refused address of one operation or path costs only that operation.

## What a Tool Sends

- **Each value has one place.** The body holds only its own fields, not the values of the path, the query or the headers.
- **The body's type** is JSON where the document offers it, then another JSON type, a form, an upload, and else the text the caller gives.
- **A body that is not an object with named fields** (a list, a text, or a choice between several forms) is one input called `body`.
- **One name in two places** gives two inputs. The plain name goes to the first of path, query, header, cookie and body; the other is called `id_body`, for example.
- **A required value with only one choice** is not an input. The tool file holds it in `static_params`. An optional one stays an input and is sent only when the caller gives it.
- **An optional body** keeps its required fields required, so such a tool cannot be called without a body.
- **A field the document describes twice** takes the first description, and a rule about which fields go together (`oneOf`, `anyOf`) is not checked. The service still checks both.
- **A field that only the answer has** (`readOnly`) is not an input.
- **A part of an upload** that holds JSON goes out as `application/json`. Another type that `encoding` names for a part is not sent.
- **A parameter in the path** is always required, unless it has a default.
- **The headers `Accept`, `Content-Type`, `Authorization` and `Host`** are never inputs. Where a document requires `Authorization` and defines no sign-in, the import names a variable for it: put in the whole value, with a word such as `Bearer` in front if the service wants one. No variable is named for an operation with an empty `security` list, which means "no sign-in", or when you pass `--auth-key`. The import names the tools that leave out a `Host` header. A sign-in that wants its key in `Host` counts as not supported.
- **`$ref` definitions** are written into the tool file. A definition inside itself and an unknown `$ref` take any value, and the import names these tools.

## The Tool File

```yaml
# example: not gateway.yaml
# Auto-generated from OpenAPI spec
# Get a user by ID

fulcrum: "1.0"
name: getuser
description: Get a user by ID

schema:
  input:
    type: object
    properties:
      id:
        type: string
    required:
      - id
  output:
    type: object
    properties:
      id:
        type: string
      name:
        type: string

providers:
  primary:
    service: rest
    cost_per_call: 0
    timeout: 30
    config:
      base_url: https://api.example.com
      path: /users/{id}
      method: GET

cache:
  strategy: exact
  ttl: 300

auth:
  required: false

metadata:
  import: { name: "test_api", address: "https://api.example.com" }
  category: api
  tags: [openapi, generated]
  cost_category: unknown
  execution_time: medium
  read_only: true
```

You can change it by hand; check it afterwards with `mcp-gateway cap validate <file>`. Often worth a change: a shorter cache `ttl` for data that changes often, `response_path` to take out one part of the answer, `timeout` for a slow API, and `cost_per_call` for a paid one.

| In the document | In the tool file |
|----------------|-----------------|
| `operationId` | `name` |
| `summary` / `description` | `description` |
| `servers`, or `schemes`, `host` and `basePath` in Swagger 2 | `config.base_url` |
| The title and the first server | `metadata.import`, by which `cap access` finds the tools of one API |
| Path and method | `config.path`, `config.method`; `metadata.read_only: true` for GET, HEAD, OPTIONS and QUERY |
| `parameters` | `config.params` (query), `config.headers` (header, and cookies in its `Cookie` line) |
| `requestBody`, or `in: body` and `in: formData` in Swagger 2 | `config.body`. A POST, PUT or PATCH without a body gets `body_content_type: none`, which sends none |
| `responses.200` schema for JSON, without a `$ref` | `schema.output`; left out otherwise |
| `security` with `securitySchemes`, or `securityDefinitions` in Swagger 2 | `auth`; a second key or a cookie goes into `config.headers` or `config.params` |

`config` is `providers.primary.config`.

### Names

The name is the `operationId`, or else the method and path: `GET /users/{id}` gives `get_users_id`. Names are lowercased, and everything but `a` to `z` and digits becomes an underscore, never two together.

When several operations want the same name, each gets it with a mark at its end, eight characters made from its method and path, such as `list_3f9a01c7`. An operation that gives no tool counts too. So when a new version of the document adds an operation with a name that was used once, importing it again also gives the tool that had the name a new one, and the old file stays. Other tools keep their names.

A name over 128 characters, prefix included, is cut to fit and gets such a mark as well.

## Request Bodies and Field Styles

`body_content_type` in a tool file says how the `body` template is sent. Without a template, JSON, a form and an upload send the inputs themselves.

| `body_content_type` | What is sent |
|---|---|
| Not set, or `application/json` | JSON |
| Another type whose last word is `json`, for example `application/merge-patch+json` or `text/json` | JSON, under that type |
| `application/x-www-form-urlencoded` | A form |
| `multipart/form-data` | An upload |
| Any other type, for example `text/plain` or `application/jwt` | The filled `body` template as plain text |

`styles` says how one form, upload or query field is written. A field you do not name uses `brackets` in a form or upload; in a query a list uses `repeat` and an object `json`.

| Style | `tags` with the entries `a` and `b` |
|---|---|
| `brackets` | `tags[]=a&tags[]=b` |
| `repeat` | `tags=a&tags=b` |
| `commas` | `tags=a,b`; an entry with a comma in it is refused |
| `json` | `tags=["a","b"]` |
| `file` | Uploads only: the input is the content of a file as base64 text |

```yaml
# example: not gateway.yaml
config:
  method: POST
  path: /documents
  body_content_type: multipart/form-data
  styles: { document: file, tags: commas }
```

A file goes out with its field's name as file name and the type `application/octet-stream`. Base64 makes content a third larger, so over HTTP the default request limit of 10 MiB leaves room for a file of just under 7.5 MiB.

A `static_params` value that the gateway adds to the query by itself ignores `styles`: write it in the file the way it should go out.

## Review Before Anything Is Active

`cap import` writes files the gateway can load. When someone has to review an API first, use drafts instead. They also work for GraphQL operations, Postman collections and OCI MCP packages:

```bash
# Look, without writing anything
mcp-gateway import preview --kind openapi openapi.yaml

# Write drafts the gateway does not load
mcp-gateway import apply --kind openapi petstore.yaml --output capability-drafts/petstore
mcp-gateway import apply --kind graphql github-graphql.yaml --output capability-drafts/github
mcp-gateway import apply --kind postman collection.json --output capability-drafts/postman
```

The same source always gives the same plan. It names the risks and what needs a review: tools that change data, broad access, an unclear sign-in, unbounded queries, a missing licence or origin. `import apply` also writes a manifest with the digests of the plan and the source, the written files, the skipped drafts, the operations that gave none (`not_imported`), the open reviews, the next steps and a command that undoes it. Then move a reviewed draft into a capability directory. An OCI MCP package can only be previewed: `apply` records it as skipped.

| Option | Default | What it does |
|--------|---------|-------------|
| `--kind <KIND>` | Required | `openapi`, `graphql`, `postman`, or `oci-mcp-package` |
| `-f, --format <FORMAT>` | `table` | `table`, `json`, or `plain`. Use `json` to compare plans or keep them as evidence |
| `--source-name <NAME>` | File stem | Source name for OpenAPI and GraphQL plans, and the import's name for `cap access` |
| `--context-integrity-profile <PROFILE>` | `imported_tool_baseline` | Policy profile attached to the drafts |
| `-o, --output <DIR>` | `capability-drafts` | `apply` only: where the drafts and the manifest go |
| `--access <ACCESS>` | `read-only` | `apply` only: `read-write` saves the tools that change data switched on |
| `--force` | Off | `apply` only: replace existing drafts and the manifest. If a file it would remove, such as `a.yml` for the tool `a`, holds something else, nothing is imported and the message names the file |

For review tools, the JSON has `draft.trust_card.activation_review` with the fixed fields `enabled_by_default`, `verdict`, `highest_risk_level`, `risk_count`, `review_gate_count`, `manual_review_gate_count`, `auto_resolvable_gate_count` and `human_review_required`.

| Area | Free/core | Enterprise license category |
|------|-----------|-----------------------------|
| Local OpenAPI import | Generate and validate capability files | Organization import policies and approval workflows |
| Protocol import planner | Disabled drafts, deterministic diffs, TrustCard activation-review summaries, risk annotations | Private registry sync, OCI package policy, centralized review evidence |
| GraphQL/Postman/OCI metadata planning | Local preview and safe draft generation | Org templates, package provenance enforcement, fleet rollout controls |
| Rollback | Reversible pre-activation drafts | Audited rollback and change-control integrations |
