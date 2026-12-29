"""MCP tool definitions."""

from __future__ import annotations

import json
from contextvars import ContextVar
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp.backend import BackendError, GhidraBackend

CAP_GUI_CONTEXT = "gui_context"

GUI_ONLY_TOOLS = ("get_current_address", "get_current_function")

INSTRUCTIONS = """\
Tools for reverse engineering programs open in Ghidra. Ordinary tools use the current tab.
Call list_open_programs to discover project paths, and call_tool_for_program to run an ordinary
tool on another open program without changing tabs. Call get_program_info first to confirm the
target. Addresses are hex strings such as "0x401000". List tools are paginated: pass offset/limit
and check has_more. Prefer address-based tools for modifications; names can be ambiguous.
"""

Result = dict[str, Any]


def create_server(
    backend: GhidraBackend,
    host: str = "127.0.0.1",
    port: int = 8081,
    capabilities: set[str] | None = None,
) -> FastMCP:
    """Builds the MCP server.

    `capabilities` comes from the backend's /health. When it is None (backend not reachable at
    startup) every tool is registered.
    """
    mcp = FastMCP("ghidra-mcp", instructions=INSTRUCTIONS, host=host, port=port)
    gui_context = capabilities is None or CAP_GUI_CONTEXT in capabilities
    target_program: ContextVar[str | None] = ContextVar("target_program", default=None)

    def call(method: str, endpoint: str, **params: Any) -> Any:
        program = target_program.get()
        if program is not None:
            endpoint = f"target/{endpoint}"
            params["program"] = program
        try:
            return backend.request(method, endpoint, params)
        except BackendError as e:
            raise ToolError(str(e)) from e

    def get(endpoint: str, **params: Any) -> Any:
        return call("GET", endpoint, **params)

    def post(endpoint: str, **params: Any) -> Any:
        return call("POST", endpoint, **params)

    # ---- Program ---------------------------------------------------------------------------

    @mcp.tool()
    def list_open_programs() -> list[Result]:
        """List open programs with their project_path and whether each is the current tab.
        In headless mode, this lists the single loaded program."""
        return get("programs")

    @mcp.tool()
    async def call_tool_for_program(program: str, tool: str, arguments: dict[str, Any]) -> Result:
        """Run an existing analysis or modification tool on an open program without switching tabs.
        program is the exact project_path from list_open_programs; tool and arguments are the
        ordinary MCP tool name and its usual arguments. GUI location tools always use the current
        tab and cannot be called here. Example: program='/folder/app', tool='list_functions',
        arguments={'limit': 10}."""
        if not program:
            raise ToolError("[INVALID_PARAMETER] program must be a non-empty project path")
        allowed = {item.name for item in await mcp.list_tools()} - {
            *GUI_ONLY_TOOLS, "list_open_programs", "call_tool_for_program"
        }
        if tool not in allowed:
            raise ToolError(f"[INVALID_PARAMETER] Cannot target program with tool: {tool}")
        health = get("health")
        if "program_target" not in health.get("capabilities", []):
            raise ToolError("[UNSUPPORTED] The Ghidra extension does not support program targeting; update it first")
        token = target_program.set(program)
        try:
            result = await mcp.call_tool(tool, arguments)
            if isinstance(result, tuple):
                return result[1]
            return json.loads(result[0].text)
        finally:
            target_program.reset(token)

    @mcp.tool()
    def get_program_info() -> Result:
        """Identify the target program: name, format, language/architecture, compiler spec,
        image base, address range, size, entry points, and hashes."""
        return get("program_info")

    # ---- Listings --------------------------------------------------------------------------

    @mcp.tool()
    def list_functions(offset: int = 0, limit: int = 100, filter: str | None = None) -> Result:
        """List functions (name and entry address), optionally filtered by a case-insensitive
        substring of the name."""
        return get("functions", offset=offset, limit=limit, filter=filter)

    @mcp.tool()
    def list_methods(offset: int = 0, limit: int = 100) -> list[str]:
        """Deprecated: use list_functions. Lists function names only."""
        page = get("functions", offset=offset, limit=limit)
        return [f["name"] for f in page["items"]]

    @mcp.tool()
    def search_functions_by_name(query: str, offset: int = 0, limit: int = 100) -> Result:
        """Search for functions whose name contains the given substring (case-insensitive)."""
        if not query:
            raise ToolError("[MISSING_PARAMETER] query is required")
        return get("functions", offset=offset, limit=limit, filter=query)

    @mcp.tool()
    def list_classes(offset: int = 0, limit: int = 100) -> Result:
        """List class namespaces (fully qualified names)."""
        return get("classes", offset=offset, limit=limit)

    @mcp.tool()
    def list_namespaces(offset: int = 0, limit: int = 100) -> Result:
        """List all non-global namespaces (fully qualified names)."""
        return get("namespaces", offset=offset, limit=limit)

    @mcp.tool()
    def list_segments(offset: int = 0, limit: int = 100) -> Result:
        """List memory blocks with address range, size, and permissions."""
        return get("segments", offset=offset, limit=limit)

    @mcp.tool()
    def list_imports(offset: int = 0, limit: int = 100) -> Result:
        """List imported (external) symbols and their libraries."""
        return get("imports", offset=offset, limit=limit)

    @mcp.tool()
    def list_exports(offset: int = 0, limit: int = 100) -> Result:
        """List exported symbols / entry points."""
        return get("exports", offset=offset, limit=limit)

    @mcp.tool()
    def list_data_items(offset: int = 0, limit: int = 100) -> Result:
        """List defined data with address, label, type, and value."""
        return get("data", offset=offset, limit=limit)

    @mcp.tool()
    def list_strings(offset: int = 0, limit: int = 200, filter: str | None = None) -> Result:
        """List defined strings with their addresses, optionally filtered by a case-insensitive
        substring of the content."""
        return get("strings", offset=offset, limit=limit, filter=filter)

    # ---- Functions -------------------------------------------------------------------------

    @mcp.tool()
    def get_function_by_address(address: str) -> Result:
        """Get the function at or containing an address: name, signature, body range,
        calling convention."""
        return get("function", address=address)

    if gui_context:

        @mcp.tool()
        def get_current_address() -> Result:
            """Get the address currently selected in the Ghidra GUI listing."""
            return get("current_address")

        @mcp.tool()
        def get_current_function() -> Result:
            """Get the function containing the address currently selected in the Ghidra GUI."""
            return get("current_function")

    @mcp.tool()
    def decompile_function(name: str) -> Result:
        """Decompile a function by name and return C pseudocode. Fails if the name is ambiguous;
        use decompile_function_by_address in that case."""
        return get("decompile", name=name)

    @mcp.tool()
    def decompile_function_by_address(address: str) -> Result:
        """Decompile the function at or containing an address and return C pseudocode.
        If no function exists, use create_function first."""
        return get("decompile_function", address=address)

    @mcp.tool()
    def decompile_function_with_mode(address: str, mode: Literal["arm", "thumb"]) -> Result:
        """Decompile an existing ARM function using ARM or Thumb instruction decoding.
        Runs on an isolated snapshot; the original program is not changed. The entire existing
        function body must be decodable in the requested mode. Requires a compatible ARM language.
        For other open programs use call_tool_for_program."""
        return get("decompile_with_mode", address=address, mode=mode)

    @mcp.tool()
    def disassemble_function(address: str, offset: int = 0, limit: int = 500) -> Result:
        """Disassemble the instructions in a function's body (address, bytes, instruction,
        end-of-line comment)."""
        return get("disassemble_function", address=address, offset=offset, limit=limit)

    # ---- References ------------------------------------------------------------------------

    @mcp.tool()
    def get_xrefs_to(address: str, offset: int = 0, limit: int = 100) -> Result:
        """List references to an address, with the function each reference comes from."""
        return get("xrefs_to", address=address, offset=offset, limit=limit)

    @mcp.tool()
    def get_xrefs_from(address: str, offset: int = 0, limit: int = 100) -> Result:
        """List references from a single instruction or data address."""
        return get("xrefs_from", address=address, offset=offset, limit=limit)

    @mcp.tool()
    def get_function_xrefs(
        name: str | None = None, address: str | None = None, offset: int = 0, limit: int = 100
    ) -> Result:
        """List references to a function's entry point, by name or (preferably) address."""
        if not name and not address:
            raise ToolError("[MISSING_PARAMETER] name or address is required")
        return get("function_xrefs", name=name, address=address, offset=offset, limit=limit)

    @mcp.tool()
    def get_function_calls(
        address: str,
        direction: Literal["both", "callers", "callees"] = "both",
        offset: int = 0,
        limit: int = 100,
    ) -> Result:
        """Function-level call graph, one level deep. Callers are call sites that reach this
        function; callees are calls made from anywhere in its body, including indirect calls
        (direct=false). offset/limit apply to each list separately."""
        return get(
            "function_calls", address=address, direction=direction, offset=offset, limit=limit
        )

    # ---- Memory ----------------------------------------------------------------------------

    @mcp.tool()
    def read_memory(address: str, length: int = 64) -> Result:
        """Read up to 4096 bytes of program memory as hex and ASCII. Unmapped or uninitialized
        bytes are shown as '??' and listed in `gaps`."""
        return get("read_memory", address=address, length=length)

    # ---- Modifications ---------------------------------------------------------------------

    @mcp.tool()
    def create_function(address: str, name: str | None = None) -> Result:
        """Disassemble if necessary and create a function at an address. Fails if the address
        belongs to an existing function. Omit name to use Ghidra's default."""
        return post("create_function", address=address, name=name)

    @mcp.tool()
    def create_structure(name: str, fields: list[dict[str, str]], category: str = "/") -> Result:
        """Create a structure in a data type category. Fields are ordered objects with 'name'
        and 'type' keys, e.g. [{"name": "count", "type": "int"}]. Types must have fixed size.
        Field types may be arrays or pointers, e.g. "char[16]" or "int *".
        Fields are laid out sequentially without automatic padding.
        This only defines the type; use create_data to declare it at an address."""
        return post("create_structure", name=name, fields=json.dumps(fields), category=category)

    @mcp.tool()
    def create_data(
        address: str, type: str, count: int | None = None, clear_existing: bool = False
    ) -> Result:
        """Declare data at an address: a primitive, pointer, structure name, or array. For an
        array give the element type and count (type="Item", count=8), or use array syntax
        (type="char[16]"). Fails if the range holds data or instructions unless clear_existing
        is true, which removes them first. Function code is never cleared."""
        return post(
            "create_data",
            address=address,
            type=type,
            count=count,
            clear_existing="true" if clear_existing else None,
        )

    @mcp.tool()
    def rename_function_by_address(function_address: str, new_name: str) -> Result:
        """Rename the function at or containing an address."""
        return post(
            "rename_function_by_address", function_address=function_address, new_name=new_name
        )

    @mcp.tool()
    def rename_function(old_name: str, new_name: str) -> Result:
        """Rename a function by its current name. Fails if the name is ambiguous; prefer
        rename_function_by_address."""
        return post("rename_function", old_name=old_name, new_name=new_name)

    @mcp.tool()
    def rename_data(address: str, new_name: str) -> Result:
        """Rename the label of defined data (or an existing symbol) at an address."""
        return post("rename_data", address=address, new_name=new_name)

    @mcp.tool()
    def rename_variable(
        old_name: str,
        new_name: str,
        function_address: str | None = None,
        function_name: str | None = None,
    ) -> Result:
        """Rename a local variable or parameter as shown in the decompiler. Identify the function
        by function_address (preferred) or function_name."""
        if not function_address and not function_name:
            raise ToolError("[MISSING_PARAMETER] function_address or function_name is required")
        return post(
            "rename_variable",
            function_address=function_address,
            function_name=function_name,
            old_name=old_name,
            new_name=new_name,
        )

    @mcp.tool()
    def set_function_prototype(function_address: str, prototype: str) -> Result:
        """Set a function's signature from a C prototype, e.g. "int foo(char *buf, int len)"."""
        return post("set_function_prototype", function_address=function_address, prototype=prototype)

    @mcp.tool()
    def set_local_variable_type(function_address: str, variable_name: str, new_type: str) -> Result:
        """Set the data type of a decompiler variable, e.g. "char *", "DWORD", "MY_STRUCT *"."""
        return post(
            "set_local_variable_type",
            function_address=function_address,
            variable_name=variable_name,
            new_type=new_type,
        )

    @mcp.tool()
    def set_decompiler_comment(address: str, comment: str) -> Result:
        """Set the pre-comment at an address (shown in the decompiler). An empty comment clears
        it."""
        return post("set_decompiler_comment", address=address, comment=comment)

    @mcp.tool()
    def set_disassembly_comment(address: str, comment: str) -> Result:
        """Set the end-of-line comment at an address (shown in the disassembly). An empty comment
        clears it."""
        return post("set_disassembly_comment", address=address, comment=comment)

    return mcp
