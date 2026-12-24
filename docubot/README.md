# docubot chapters

Each folder here is one docubot doc set: specs under `docubot/`, their pages and pictures under `content/`. They need the
docubot kit checked out; run them from the kit:

    make chapter T=../../connector-fortigate-cloud/docubot/<folder> CH=<chapter>

Addresses and sign-ins in `labconfig.yaml` are placeholders. Real values go in `labconfig.local.yaml` beside it (gitignored).
