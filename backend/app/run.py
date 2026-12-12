"""Start uvicorn with HTTPS and hand its SSLContext to tlsrt for hot certificate reloads."""
import os

import uvicorn

from . import tlsrt


def main():
    config = uvicorn.Config(
        "app.main:app",
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "8443")),
        ssl_certfile=tlsrt.SERVER_CRT,
        ssl_keyfile=tlsrt.SERVER_KEY,
        proxy_headers=True,
        forwarded_allow_ips=os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1"),
        workers=1,
        log_level=os.environ.get("LOG_LEVEL", "info").lower(),
    )
    config.load()          # builds config.ssl; Server.run() won't load again
    tlsrt.attach(config.ssl)
    uvicorn.Server(config).run()


if __name__ == "__main__":
    main()
