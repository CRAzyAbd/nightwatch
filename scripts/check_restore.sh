#!/bin/sh
# Run inside the disposable staging db container, after traffic stops.
set -eu
umask 077
[ "${POSTGRES_USER:-}" = nightwatch ] || exit 1
export PGUSER="$POSTGRES_USER" PGHOST=/var/run/postgresql
scratch=$(mktemp -d /tmp/nightwatch_restore_XXXXXXXXXX)
destination=${scratch##*/}
created=no
cleanup() {
    rm -f "$scratch/backup.dump" "$scratch/original" "$scratch/restored"
    rmdir "$scratch"
    if [ "$created" = yes ]; then
        dropdb "$destination"
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

pg_dump -Fc --file="$scratch/backup.dump" nightwatch
createdb --template=template0 "$destination"
created=yes
pg_restore --exit-on-error --single-transaction --dbname="$destination" "$scratch/backup.dump"

for table in request_logs stats_daily blocked_ips otp_counters operator_events policy_versions review_cases review_feedback case_events; do
    query="COPY (SELECT * FROM public.$table ORDER BY id) TO STDOUT"
    psql -Xq -v ON_ERROR_STOP=1 -d nightwatch -c "$query" > "$scratch/original"
    psql -Xq -v ON_ERROR_STOP=1 -d "$destination" -c "$query" > "$scratch/restored"
    if [ "$table" != blocked_ips ] && [ "$table" != policy_versions ] && [ "$table" != review_cases ] && [ "$table" != review_feedback ] && [ "$table" != case_events ] && [ ! -s "$scratch/original" ]; then
        echo "Missing $table data. Run the staging smoke test first." >&2
        exit 1
    fi
    cmp -s "$scratch/original" "$scratch/restored" || {
        echo "Restore mismatch in $table. Stop traffic before testing." >&2
        exit 1
    }
    echo "Verified $table against a restored copy."
done
