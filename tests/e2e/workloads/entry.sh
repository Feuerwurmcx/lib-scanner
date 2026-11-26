#!/bin/sh
# entrypoint: changes directory, then starts the app by a relative path
cd /app/sub
exec ./tool.sh
