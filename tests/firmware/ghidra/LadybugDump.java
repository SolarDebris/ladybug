// tests/firmware/ghidra_check.py's other half: after LadybugImport, write
// what the program now holds as JSON -- functions and their names, memory
// blocks, references from instructions to device registers, bookmarks,
// comments -- for the check to compare with what was imported.
//@category ladybug

import java.io.FileWriter;
import java.util.ArrayList;
import java.util.List;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class LadybugDump extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String out = getScriptArgs()[0];
		JsonObject root = new JsonObject();
		JsonArray funcs = new JsonArray();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			JsonObject o = new JsonObject();
			o.addProperty("address", String.format("0x%08x", f.getEntryPoint().getOffset()));
			o.addProperty("name", f.getName());
			o.addProperty("imported", f.getSymbol().getSource() == SourceType.IMPORTED);
			String plate = getPlateComment(f.getEntryPoint());
			if (plate != null) o.addProperty("plate", plate);
			funcs.add(o);
		}
		root.add("functions", funcs);
		JsonArray blocks = new JsonArray();
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			JsonObject o = new JsonObject();
			o.addProperty("name", b.getName());
			o.addProperty("start", String.format("0x%08x", b.getStart().getOffset()));
			o.addProperty("size", b.getSize());
			o.addProperty("volatile", b.isVolatile());
			blocks.add(o);
		}
		root.add("blocks", blocks);
		int devRefs = 0;
		JsonArray refs = new JsonArray();
		for (Address a : currentProgram.getReferenceManager().getReferenceSourceIterator(currentProgram.getMinAddress(), true)) {
			for (Reference r : currentProgram.getReferenceManager().getReferencesFrom(a)) {
				if (r.getSource() != SourceType.IMPORTED) continue;
				devRefs++;
				if (refs.size() < 400) {
					JsonObject o = new JsonObject();
					o.addProperty("from", String.format("0x%08x", a.getOffset()));
					o.addProperty("to", String.format("0x%08x", r.getToAddress().getOffset()));
					o.addProperty("type", r.getReferenceType().getName());
					String c = currentProgram.getListing().getComment(CodeUnit.EOL_COMMENT, a);
					if (c != null) o.addProperty("comment", c);
					refs.add(o);
				}
			}
		}
		root.addProperty("imported_refs", devRefs);
		root.add("refs", refs);
		int marks = 0;
		// GhidraScript.createBookmark files a Note with the category given.
		var it = currentProgram.getBookmarkManager().getBookmarksIterator();
		while (it.hasNext()) {
			Bookmark b = it.next();
			if ("ladybug coverage".equals(b.getCategory())) marks++;
		}
		root.addProperty("coverage_bookmarks", marks);
		List<String> labels = new ArrayList<>();
		for (var s : currentProgram.getSymbolTable().getAllSymbols(true)) {
			if (s.getSource() == SourceType.IMPORTED && labels.size() < 2000) labels.add(s.getName() + "@" + String.format("0x%08x", s.getAddress().getOffset()));
		}
		root.add("imported_symbols", new Gson().toJsonTree(labels));
		try (FileWriter w = new FileWriter(out)) {
			new Gson().toJson(root, w);
		}
	}
}
