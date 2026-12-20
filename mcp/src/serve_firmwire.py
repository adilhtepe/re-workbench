"""Start the FirmWire MCP server from source.

Python puts this file's folder first on the import path, and that folder is
where the firmwire_server package lives, so nothing needs installing.
"""

from firmwire_server.server import main

if __name__ == "__main__":
    main()
