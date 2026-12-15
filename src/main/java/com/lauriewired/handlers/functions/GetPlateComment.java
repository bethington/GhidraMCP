package com.lauriewired.handlers.functions;

import com.lauriewired.handlers.Handler;
import com.sun.net.httpserver.HttpExchange;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import javax.swing.*;

import static com.lauriewired.util.ParseUtils.*;
import static ghidra.program.util.GhidraProgramUtilities.getCurrentProgram;

public class GetPlateComment extends Handler {
	/**
	 * Constructor for the GetPlateComment handler.
	 * 
	 * @param tool The plugin tool instance.
	 */
	public GetPlateComment(PluginTool tool) {
		super(tool, "/get_plate_comment");
	}

	@Override
	public void handle(HttpExchange exchange) throws IOException {
		Map<String, String> qparams = parseQueryParams(exchange);
		String address = qparams.get("address");

		String result = getPlateComment(address);
		sendResponse(exchange, result);
	}

	/**
	 * Retrieves the plate comment for a function at the given address.
	 * 
	 * @param addressStr The address of the function.
	 * @return A JSON string containing the plate comment or an error.
	 */
	@SuppressWarnings("deprecation")
	private String getPlateComment(String addressStr) {
		Program program = getCurrentProgram(tool);
		if (program == null) {
			return "{\"error\": \"No program loaded\"}";
		}

		final StringBuilder result = new StringBuilder();
		final AtomicReference<String> errorMsg = new AtomicReference<>(null);

		try {
			SwingUtilities.invokeAndWait(() -> {
				try {
					Address addr = program.getAddressFactory().getAddress(addressStr);
					if (addr == null) {
						errorMsg.set("Invalid address: " + addressStr);
						return;
					}

					Function func = program.getFunctionManager().getFunctionAt(addr);
					if (func == null) {
						errorMsg.set("No function at address: " + addressStr);
						return;
					}

					String comment = func.getComment();
					result.append("{");
					result.append("\"address\": \"").append(addressStr).append("\", ");
					if (comment != null) {
						// Escape the comment for JSON
						String escapedComment = comment
							.replace("\\", "\\\\")
							.replace("\"", "\\\"")
							.replace("\n", "\\n")
							.replace("\r", "\\r")
							.replace("\t", "\\t");
						result.append("\"comment\": \"").append(escapedComment).append("\"");
					} else {
						result.append("\"comment\": null");
					}
					result.append("}");
				} catch (Exception e) {
					errorMsg.set(e.getMessage());
				}
			});

			if (errorMsg.get() != null) {
				return "{\"error\": \"" + errorMsg.get().replace("\"", "\\\"") + "\"}";
			}
		} catch (Exception e) {
			return "{\"error\": \"" + e.getMessage().replace("\"", "\\\"") + "\"}";
		}

		return result.toString();
	}
}
