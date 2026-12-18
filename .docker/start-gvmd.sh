#!/bin/sh
# Copyright (C) 2022 Greenbone AG
#
# SPDX-License-Identifier: GPL-3.0-or-later

[ -z "$USER" ] && USER="admin"
[ -z "$PASSWORD" ] && PASSWORD="admin"

# Docker secrets take precedence over environment variables and defaults.
if [ -f /run/secrets/PASSWORD ]; then
    PASSWORD=$(cat /run/secrets/PASSWORD) || exit 1
fi
if [ -f /run/secrets/INTEGRATION_CONFIG_USER_INIT_PASSWORD ]; then
    INTEGRATION_CONFIG_USER_INIT_PASSWORD=$(cat /run/secrets/INTEGRATION_CONFIG_USER_INIT_PASSWORD) || exit 1
fi

[ -z "$GVMD_ARGS" ] && GVMD_ARGS="-f --listen-mode=666"
[ -z "$GVMD_USER" ] && GVMD_USER="gvmd"
[ -z "$PGRES_DATA" ] && PGRES_DATA="/var/lib/postgresql"

if [ -n "$GVM_CERTS" ] && [ "$GVM_CERTS" = true ]; then
    echo "Generating certs"
    gvm-manage-certs -a
fi

# check for psql connection
FILE=$PGRES_DATA/started
until test -f "$FILE"; do
    echo "waiting 1 second for ready postgres container"
    sleep 1
done
until psql -U "$GVMD_USER" -d gvmd -c "SELECT 'connected' as connection"; do
    echo "waiting 1 second to retry psql connection"
    sleep 1
done

# migrate db if necessary
gvmd --migrate || true

gvmd --create-user="$USER" --password="$PASSWORD" || true

# set the feed import owner
uid=$(gvmd --get-users --verbose | grep "^$USER " | awk '{print $2}')
gvmd --modify-setting 78eceaec-3385-11ea-b237-28d24461215b --value "$uid"
# set the agent owner
gvmd --modify-setting 1ee1f106-8b2e-461c-b426-7f5d76001b29 --value "$uid"

if [ -n "$INTEGRATION_CONFIG_USER" ] && [ -n "$INTEGRATION_CONFIG_USER_INIT_PASSWORD" ]; then
  # create integration config user
  gvmd --create-user="$INTEGRATION_CONFIG_USER" --password="$INTEGRATION_CONFIG_USER_INIT_PASSWORD" || true

  # set the integration configs owner
  uid=$(gvmd --get-users --verbose | grep "^$INTEGRATION_CONFIG_USER " | awk '{print $2}')
  gvmd --modify-setting e15e8a57-0285-439b-929a-068880b410b4 --value "$uid"
fi

echo "starting gvmd"
gvmd $GVMD_ARGS ||
    (echo "Starting gvmd failed" && exit 1)