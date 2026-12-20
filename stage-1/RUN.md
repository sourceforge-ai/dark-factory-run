# Stage 1 - run instructions

Standard library only (Python 3.12); nothing is installed at build or run time.

## Build and run (Docker)

    cd stage-1
    docker build -t exposure-stage1 .
    docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage1

The service reads `$PORT` (default 8080) and keeps its journal/state under `/data`
(declared as a VOLUME; override with `DATA_DIR`). It needs no network access at run time.

## Run without Docker

    cd stage-1
    PORT=8080 DATA_DIR=./data python -m app.server

## Unit tests

    cd stage-1
    python -m unittest discover tests
