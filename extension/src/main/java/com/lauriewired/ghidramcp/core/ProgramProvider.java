package com.lauriewired.ghidramcp.core;

import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

import ghidra.app.services.DataTypeQueryService;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;

/**
 * Supplies the program that backend requests operate on, and the execution-mode specific
 * pieces (GUI location, where writes must run).
 */
public interface ProgramProvider {

	/** Capability: the user's current location in the GUI is available. */
	String CAP_GUI_CONTEXT = "gui_context";
	String CAP_PROGRAM_TARGET = "program_target";

	/** @return the target program, or null if none is open */
	Program getProgram();

	/** @return programs available to this provider */
	default List<Program> getOpenPrograms() {
		Program program = getProgram();
		return program == null ? List.of() : List.of(program);
	}

	/** Resolve an exact project path; null retains the default program. */
	default Program getProgram(String path) {
		if (path == null) {
			return getProgram();
		}
		if (path.isEmpty()) {
			throw McpException.invalidParameter("program must be a non-empty project path");
		}
		List<Program> matches = getOpenPrograms().stream()
				.filter(program -> program.getDomainFile() != null &&
					path.equals(program.getDomainFile().getPathname()))
				.toList();
		if (matches.isEmpty()) {
			throw McpException.notFound("No open program at project path: " + path);
		}
		if (matches.size() != 1) {
			throw McpException.ambiguous("Multiple open programs at project path: " + path);
		}
		return matches.get(0);
	}

	/** @return "gui" or "headless" */
	String mode();

	Set<String> capabilities();

	default Address getCurrentAddress() {
		throw McpException.unsupported("The current GUI location is not available in " + mode() + " mode");
	}

	/** @return a data type service for type lookups, or null if none is available */
	default DataTypeQueryService getDataTypeService() {
		return null;
	}

	/**
	 * Runs a program-modifying action on the thread that writes must use, and returns its result.
	 * Runtime exceptions thrown by the action propagate to the caller.
	 */
	<T> T runWrite(Supplier<T> action);
}
