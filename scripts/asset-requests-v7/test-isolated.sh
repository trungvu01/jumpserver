#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
image=pam/core:asset-requests-v7-final
source_pg=${PAM_V7_SOURCE_PG:-pam-lab-postgresql-1}
source_core=${PAM_V7_SOURCE_CORE:-pam-lab-core-1}
# A private, non-routed network; no host port or live lab volume is mounted.
suffix="$(date +%s)-$$"
network="pam-v7-isolated-$suffix"
pg="pam-v7-pg-$suffix"
redis="pam-v7-redis-$suffix"
core="pam-v7-core-$suffix"
tmp=$(mktemp -d "$HOME/.pam-v7-isolated.XXXXXX")
chmod 700 "$tmp"
network_created=0
pg_created=0
redis_created=0
core_created=0
cleanup() {
  if [[ $core_created == 1 ]]; then docker rm -f "$core" >/dev/null 2>&1 || true; fi
  if [[ $redis_created == 1 ]]; then docker rm -f -v "$redis" >/dev/null 2>&1 || true; fi
  if [[ $pg_created == 1 ]]; then docker rm -f -v "$pg" >/dev/null 2>&1 || true; fi
  if [[ $network_created == 1 ]]; then docker network rm "$network" >/dev/null 2>&1 || true; fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for img in "$image" postgres:18.6-bookworm redis:7.4.10-bookworm; do
  docker image inspect "$img" >/dev/null
done
docker container inspect "$source_pg" "$source_core" >/dev/null
# Credentials for the temporary containers are generated locally and never
# printed. Reuse existing SECRET_KEY if it is available in the core env,
# because the cloned database may contain encrypted settings.
python3 - "$source_core" "$tmp" <<'PY'
import json, secrets, subprocess, sys
from pathlib import Path
source, directory = sys.argv[1:]
data = json.loads(subprocess.check_output(['docker','inspect',source]))[0]
env = dict(item.split('=',1) for item in data['Config']['Env'] if '=' in item)
db_password = secrets.token_hex(32)
redis_password = secrets.token_hex(32)
secret_key = env.get('SECRET_KEY') or secrets.token_hex(48)
values = {
    'DB_ENGINE': 'postgresql', 'DB_HOST': 'pg-v7-test', 'DB_PORT': '5432',
    'DB_NAME': 'pam_v7_test', 'DB_USER': 'postgres', 'DB_PASSWORD': db_password,
    'REDIS_HOST': 'redis-v7-test', 'REDIS_PORT': '6379',
    'REDIS_PASSWORD': redis_password, 'REDIS_DB': '0',
    'SECRET_KEY': secret_key, 'BOOTSTRAP_TOKEN': secrets.token_hex(32),
    'PAM_V7_ENABLE_APPROVAL': '1',
}
for key in ('PAM_V7_TEST_REVIEWER','PAM_V7_TEST_REQUESTER'):
    import os
    if key in os.environ: values[key] = os.environ[key]
assert all('\n' not in v and '\r' not in v for v in values.values())
base = Path(directory)
for name, content in {
    'core.env': ''.join(f'{k}={v}\n' for k,v in values.items()),
    'pg.env': f'POSTGRES_USER=postgres\nPOSTGRES_DB=pam_v7_test\nPOSTGRES_PASSWORD={db_password}\n',
    'redis.conf': f'bind 0.0.0.0\nport 6379\nrequirepass {redis_password}\nsave ""\nappendonly no\n',
}.items():
    p = base/name
    p.write_text(content)
    p.chmod(0o600)
PY
echo "===== CREATE ISOLATED SERVICES ====="
docker network create --internal "$network" >/dev/null
network_created=1
docker run -d --name "$pg" --network "$network" --network-alias pg-v7-test \
  --env-file "$tmp/pg.env" postgres:18.6-bookworm >/dev/null
pg_created=1
# Redis image may drop privileges; mount config via a readable file within a
# private host directory, without publishing the service or its password.
chmod 644 "$tmp/redis.conf"
docker run -d --name "$redis" --network "$network" --network-alias redis-v7-test \
  -v "$tmp/redis.conf:/etc/redis/pam-v7.conf:ro" redis:7.4.10-bookworm \
  redis-server /etc/redis/pam-v7.conf >/dev/null
redis_created=1
for i in $(seq 1 60); do
  if docker exec "$pg" pg_isready -U postgres -d pam_v7_test >/dev/null 2>&1; then
    # The entrypoint's temporary server listens only on the local socket.
    # Wait for TCP before streaming the restore.
    if docker exec "$pg" pg_isready -h 127.0.0.1 -U postgres -d pam_v7_test >/dev/null 2>&1; then break; fi
  fi
  sleep 1
done
docker exec "$pg" pg_isready -h 127.0.0.1 -U postgres -d pam_v7_test >/dev/null
echo "===== READ-ONLY SNAPSHOT OF LAB DATABASE INTO ISOLATED POSTGRES ====="
# Verify the database selected by the source postgres image actually has PAM.
docker exec "$source_pg" sh -ec '
  export PGPASSWORD="${POSTGRES_PASSWORD:-}"
  psql -X -v ON_ERROR_STOP=1 -At -U "${POSTGRES_USER:-postgres}" \
    -d "${POSTGRES_DB:-${POSTGRES_USER:-postgres}}" \
    -c "select to_regclass('\''public.perms_assetpermission'\'') is not null" | grep -qx t
'
# Stream a consistent pg_dump snapshot; do not create an unencrypted dump file.
# No SQL writes are directed to the source PostgreSQL container.
docker exec "$source_pg" sh -ec '
  export PGPASSWORD="${POSTGRES_PASSWORD:-}"
  exec pg_dump -Fc --no-owner --no-privileges \
    -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-${POSTGRES_USER:-postgres}}"
' | docker exec -i "$pg" pg_restore --exit-on-error --no-owner --no-privileges \
      -U postgres -d pam_v7_test
echo "===== RUN CANDIDATE ON ISOLATED NETWORK ====="
# Use no compose configuration, no live volumes, and no external network.
# The Python preflight checks the effective DB host and DB name before setup.
core_created=1
docker run --rm --name "$core" --network "$network" \
  --env-file "$tmp/core.env" \
  -v "$here/integration.py:/tmp/pam-v7-integration.py:ro" \
  -w /opt/jumpserver/apps --entrypoint bash "$image" \
  -ec 'PYTHONPATH=/opt/jumpserver/apps python /tmp/pam-v7-integration.py'
echo "Temporary test services will be removed. Live lab services were not restarted."
