// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Servers › Settings, list level: bringing in the servers found in other
// clients' config files. Each find arrives switched off and is never started
// here; each is switched on alone, through the shell's confirm. Every sentence
// this panel shows is written once, below, and the rows read them from here.

/** The panel's sentences and labels; functions take what the sentence names. */
export const WORDS = {
  title: 'Bring in servers found on this machine',
  legend: 'Found in other clients’ files',
  listFailed: 'No list of found servers came back from the gateway.',
  stale: 'This list might be slightly out of date.',
  group: (source, file, n) => `From ${source} · ${n} found in ${file}`,
  values: (names) => `${names.length} values held: ${names.join(', ')}`,
  unreadable: (file, source) => `Could not read ${file} (${source}).`,
  underList: 'Everything here arrives switched off, and nothing gets started. To try a server out first, enter its command or URL in the Add a server card further down.',
  bringIn: (n) => `Bring in ${n} server${n === 1 ? '' : 's'}`,
  noneTicked: 'Select at least one server first.',
  waiting: 'waiting',
  bringing: (name) => `Bringing in ${name}…`,
  broughtIn: 'brought in',
  failed: 'failed',
  staleTwice: 'gateway.yaml changed again during the run.',
  findChanged: 'Its entry in the client’s file is different from when this list was read.',
  noConfirm: 'No confirmation came back for this server.',
  reReadFailed: 'The list couldn’t be refreshed, so this view comes from the gateway’s replies.',
  existsNow: 'There is now a server with this name, but this run didn’t confirm adding it. Open it to check.',
  goneFromFile: 'gone from its file',
  summary: (n) => `Brought in ${n} server${n === 1 ? '' : 's'}, all switched off.`,
  rest: (m) => `Bring in the rest (${m})`,
  switchOn: 'Switch on…',
  verb: 'Switch on',
  progress: (name) => `Switching ${name} on…`,
  runsHere: (name) => `${name} will run on this machine under the gateway’s user account.`,
  runsThere: (name, url) => `The gateway will connect to ${name} at ${url}.`,
  everyTool: 'All of its tools become usable, including ones that change things. You can limit them on its page.',
  reachedBy: (names, more) => `Keys that can reach it: ${names.join(', ')}${more ? ` and ${more} more` : ''}.`,
  noKey: 'No key can reach it yet.',
  keysUnread: 'The key list didn’t load, so who can reach it isn’t shown.',
  activity: 'Activity will record this under your name.',
  on: 'switched on',
  onAfterRestart: 'on in the config; takes effect at the next restart',
  gone: { reason: 'This server no longer exists on the gateway.', next: 'Reload the list.' },
  refusedReason: 'The gateway didn’t turn it on.',
  refusedNext: 'Try again from its page.',
  forbiddenReason: 'This key isn’t allowed to switch servers on.',
  forbiddenNext: 'Ask an admin, or use a key that has this permission.',
  notConfirmed: (name) => `Not confirmed. Open ${name}'s page to see whether it is on.`,
};

/** A refusal's sentence by its reason code; a code never reaches the page. */
export const REFUSALS = {
  needs_client_only_secret: 'Needs a value that only its own client can provide.',
  literal_default: 'Its config holds a fixed default value, and the gateway won’t copy that.',
  credential_in_url: 'There may be a credential inside its address.',
  cleartext_credential: 'It would pass a credential to another machine without encryption.',
  literal_in_template: 'One of its values combines fixed text and a variable.',
  capabilities_name: 'This gateway already uses that name for its built-in tools.',
  managed: 'The gateway already has a server with this name.',
  invalid_name: 'That name can’t be used for a server.',
  value_too_large: 'One value is bigger than the secret store accepts.',
  no_config_file: 'There is no gateway.yaml on this gateway to add it to.',
};
export const OTHER_REFUSAL = 'The gateway can’t bring this server in.';
