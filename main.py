"""Run the IRA API on localhost."""

import os

import uvicorn


def main() -> None:
    host = os.getenv("IRA_HOST", "127.0.0.1")
    port = int(os.getenv("IRA_PORT", "8000"))
    uvicorn.run("ira.api:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    main()
