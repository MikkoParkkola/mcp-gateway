---
change: An install that worked on 3.5 can meet three new refusals on its first save or start: a Unix config owned by another account (`foreign-owner`), a Linux file whose security label cannot be kept (`label-not-kept`), and a config-write file left in a config folder the gateway cannot write
action: Usually none. On a refusal, follow the sentence it prints: give the file to the gateway's account or run the gateway as the file's owner, let the gateway's account set the label or take the label off, or fix access to the config folder
---
## Refusals an upgraded install can meet on its first save or start

**Startup:** no notice; the first two stop a save, the third stops the start with its own error

The upgrade itself changes none of these files. Each refusal leaves the file as it was, and its message names the file and the account ids. The texts below are what the gateway prints, with the parts in angle brackets filled in.

**A config owned by another account (Unix).** A config another account owns, and that this gateway may read (for example a root-owned config mounted into a container and readable through the gateway's group), still loads. A save to it is refused, because the new copy would belong to the gateway's account instead:

- What you see: `foreign-owner: refused to replace <file>: the file belongs to uid <owner>, but this gateway runs as uid <uid>. Nothing was written. To save it, run the gateway as uid <owner>, or hand the file to uid <uid> (chown <uid> <file>).`
- What you do: run the gateway as the file's owner, or give the file to the gateway's account.

**A security label that cannot be kept (Linux).** A save carries the file's SELinux or SMACK label over to the new copy. When the gateway's account may not set that label, the save is refused:

- What you see: `label-not-kept: refused to replace <file>: the new copy could not be given the file's <label> security label as uid <uid>. Nothing was written. To save it, give uid <uid> the right to set that label, or remove the label from the file.`
- What you do: let the gateway's account set that label, or take the label off the file.

**A config folder the gateway cannot write.** A config in a read-only folder (a Kubernetes ConfigMap mount, a root-owned `/etc` folder under an unprivileged gateway) starts as before when nothing else is beside it. When a config-write file is left there (`.gateway.yaml.replace-journal`, `gateway.yaml.abandoned` or `gateway.yaml.abandoned.retired`), the gateway cannot settle it and does not start:

- What you see: `This gateway could not confirm that no config write is pending beside the config. Fix access to the config directory, then start again.`
- What you do: give the gateway's account write access to the config folder and start again, so the gateway can settle the file. The item on reloads and the config lock says what each of these files is.
