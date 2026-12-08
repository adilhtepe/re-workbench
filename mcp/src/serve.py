"""Start the re-workbench MCP server from source.

Python puts this file's folder first on the import path, and that folder is
where the re_workbench_server package lives, so nothing needs installing.
"""

from re_workbench_server.server import main

if __name__ == "__main__":
    main()
