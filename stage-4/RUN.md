# Stage 4 - run instructions

Standard library only (Python 3.12); nothing is installed at build or run time.

## Build and run (Docker)

    cd stage-4
    docker build -t exposure-stage4 .
    docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage4

The service reads `$PORT` (default 8080) and keeps its journal/state under `/data`
(declared as a VOLUME; override with `DATA_DIR`). It needs no network access at run time.

## Run without Docker

    cd stage-4
    PORT=8080 DATA_DIR=./data python -m app

## Unit tests

    cd stage-4
    python -m unittest discover tests
