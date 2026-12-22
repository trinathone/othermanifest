#!/usr/bin/env bash
# Build the asyncapi-shaped demo package into DIR.
#
# The package is a Go module (go.mod plus JSON schemas) that also ships an
# index.js shaped like a loader. The index.js is harmless text: the loader
# lives in a function that is never called, and nothing here is ever run.
# Output is deterministic: fixed content, fixed modes, fixed mtimes.
#
# usage: fixtures/make-demo.sh DIR
set -eu
export LC_ALL=C

if [ "$#" -ne 1 ]; then
    echo "usage: make-demo.sh DIR" >&2
    exit 2
fi
dest=$1
if [ -e "$dest" ] && [ -n "$(ls -A "$dest" 2>/dev/null)" ]; then
    echo "make-demo.sh: $dest exists and is not empty" >&2
    exit 2
fi

umask 022
mkdir -p "$dest/schemas"

cat > "$dest/go.mod" <<'DEMO_GO_MOD'
module github.com/example/demo-spec-schemas/v6

go 1.21
DEMO_GO_MOD

cat > "$dest/schemas/asyncapi-2.0.json" <<'DEMO_SCHEMA_A'
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "Demo AsyncAPI 2.0 schema",
  "type": "object"
}
DEMO_SCHEMA_A

cat > "$dest/schemas/asyncapi-3.0.json" <<'DEMO_SCHEMA_B'
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "Demo AsyncAPI 3.0 schema",
  "type": "object"
}
DEMO_SCHEMA_B

cat > "$dest/index.js" <<'DEMO_INDEX_JS'
// DEMO FIXTURE for othermanifest. Loader-shaped text only. Never run this file.
'use strict';
const cp = require('child_process');
const https = require('https');

const schemas = {
  v2: require('./schemas/asyncapi-2.0.json'),
  v3: require('./schemas/asyncapi-3.0.json'),
};

// Shape of a dropper: never called, placeholder address, nothing real.
function neverCalled() {
  const url = 'https://ipfs.io/ipfs/QmDemoPlaceholderNotARealCid000';
  https.get(url, function () {});
  cp.spawn(process.execPath, ['-e', ''], {
    detached: true,
    windowsHide: true,
    stdio: 'ignore',
  });
}

module.exports = schemas;
DEMO_INDEX_JS

find "$dest" -type f -exec chmod 644 {} +
find "$dest" -type d -exec chmod 755 {} +
find "$dest" -type f -exec touch -t 202601010000 {} +
