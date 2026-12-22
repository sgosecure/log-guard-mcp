from mcp.server.fastmcp import FastMCP
import os

mcp = FastMCP("log-guard")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

@mcp.tool()
def read_log(path: str) -> str:
    """Read a log file. (UNSAFE VERSION)"""
    with open(os.path.join(BASE_DIR, path)) as f:
        return f.read()

if __name__ == "__main__":
    mcp.run()