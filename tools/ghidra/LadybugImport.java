// Import what ladybug found statically into a Ghidra program (PLAN.md M28
// PK-2): `ladybug identify`'s or `ladybug triage`'s names, triage's device
// map, an SVD's peripherals (triage --svd), and block coverage from
// `ladybug emu --coverage` (drcov).
//
//   In the GUI: Script Manager, run LadybugImport, pick the JSON (and a
//   drcov file, or cancel).
//   Headless:
//     analyzeHeadless PROJ_DIR PROJ -import fw.elf -processor ARM:LE:32:Cortex \
//         -scriptPath tools/ghidra -postScript LadybugImport.java triage.json [run.drcov]
//
// What it does with each:
//   functions   (identify's `functions`, or triage's `identify.functions`)
//               a function at each address (Thumb on ARM), named
//               SourceType.IMPORTED, a plate comment with the library and
//               how the name was found; an existing user-given name stays
//   peripherals (triage's `peripherals`, with --svd) an uninitialised,
//               volatile memory block per peripheral that is not already
//               mapped, and a label and a dword per register
//   device_map  a READ/WRITE reference from each access's instruction to
//               the register, an end-of-line comment there ("writes RCC.CR
//               = 0x00000001"), and the function's registers in its plate
//               comment
//   drcov       a "ladybug coverage" bookmark on each block that ran, and
//               the blocks coloured in the GUI
//
// The JSON schemas are docs/json.md's ladybug.identify/1 and
// ladybug.triage/1.
//@category ladybug
//@menupath Tools.ladybug.Import identify/triage JSON

import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.plugin.core.colorizer.ColorizingService;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;

public class LadybugImport extends GhidraScript {
	private int named, created, blocks, labels, refs, covered;

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		File json = args.length > 0 ? new File(args[0]) : askFile("ladybug identify/triage JSON", "Import");
		File drcov = null;
		if (args.length > 1) {
			drcov = new File(args[1]);
		} else if (args.length == 0) {
			try {
				drcov = askFile("drcov coverage (cancel for none)", "Import");
			} catch (Exception e) {
				drcov = null;
			}
		}
		JsonObject root;
		try (FileReader r = new FileReader(json, StandardCharsets.UTF_8)) {
			root = JsonParser.parseReader(r).getAsJsonObject();
		}
		String schema = str(root, "schema");
		if (schema == null || !(schema.startsWith("ladybug.identify/") || schema.startsWith("ladybug.triage/"))) {
			printerr("ladybug: " + json + " is not ladybug identify/triage JSON (schema " + schema + ")");
			return;
		}
		boolean thumb = false;
		for (JsonElement e : arr(root, "isa")) {
			if (e.getAsString().equals("thumb")) thumb = true;
		}
		JsonArray funcs = arr(root, "functions");
		if (root.has("identify") && root.get("identify").isJsonObject()) funcs = arr(root.getAsJsonObject("identify"), "functions");
		Map<Long, String> names = new HashMap<>();
		for (JsonElement e : funcs) {
			JsonObject f = e.getAsJsonObject();
			names.put(hex(f, "address"), str(f, "name"));
			importFunction(f, thumb);
		}
		if (root.has("peripherals")) {
			for (JsonElement e : arr(root, "peripherals")) importPeripheral(e.getAsJsonObject());
		}
		if (root.has("device_map") && root.get("device_map").isJsonObject()) {
			JsonObject dm = root.getAsJsonObject("device_map");
			for (JsonElement e : arr(dm, "functions")) importAccesses(e.getAsJsonObject(), thumb);
		}
		if (drcov != null) importCoverage(drcov);
		println(String.format("ladybug: %d functions named (%d created), %d peripheral blocks, %d register labels, %d device references, %d covered blocks",
			named, created, blocks, labels, refs, covered));
	}

	private void setThumb(Address a) {
		Register t = currentProgram.getProgramContext().getRegister("TMode");
		if (t == null) return;
		try {
			currentProgram.getProgramContext().setValue(t, a, a, BigInteger.ONE);
		} catch (Exception e) {
			// already code there in the other mode: leave it
		}
	}

	private Function functionAt(Address a, boolean thumb) {
		Function f = getFunctionAt(a);
		if (f != null) return f;
		if (thumb) setThumb(a);
		if (getInstructionAt(a) == null) disassemble(a);
		f = createFunction(a, null);
		if (f != null) created++;
		return f;
	}

	private void importFunction(JsonObject j, boolean thumb) throws Exception {
		Address a = toAddr(hex(j, "address"));
		String name = str(j, "name");
		if (name == null || currentProgram.getMemory().getBlock(a) == null) return;
		Function f = functionAt(a, thumb);
		if (f != null) {
			if (f.getSymbol().getSource() != SourceType.USER_DEFINED) f.setName(name, SourceType.IMPORTED);
		} else {
			createLabel(a, name, true, SourceType.IMPORTED);
		}
		named++;
		String lib = str(j, "lib");
		String how = str(j, "how");
		setPlateComment(a, "ladybug identify: " + name + (lib != null ? " [" + lib + "]" : "") + (how != null ? " (" + how + ")" : ""));
		if (j.has("aliases")) {
			for (JsonElement al : arr(j, "aliases")) createLabel(a, al.getAsString(), false, SourceType.IMPORTED);
		}
	}

	private void importPeripheral(JsonObject p) throws Exception {
		String name = str(p, "name");
		Address base = toAddr(hex(p, "base"));
		long size = p.get("size").getAsLong();
		Memory mem = currentProgram.getMemory();
		if (mem.getBlock(base) == null && size > 0) {
			Address end = base.add(size - 1);
			boolean clash = false;
			for (MemoryBlock b : mem.getBlocks()) {
				if (b.getStart().compareTo(end) <= 0 && b.getEnd().compareTo(base) >= 0) clash = true;
			}
			if (!clash) {
				MemoryBlock b = mem.createUninitializedBlock(name, base, size, false);
				b.setRead(true);
				b.setWrite(true);
				b.setExecute(false);
				b.setVolatile(true);
				b.setComment("ladybug triage --svd: " + name);
				blocks++;
			}
		}
		if (!p.has("registers")) return;
		for (JsonElement e : arr(p, "registers")) {
			JsonObject r = e.getAsJsonObject();
			Address a = toAddr(hex(r, "address"));
			if (mem.getBlock(a) == null) continue;
			createLabel(a, name + "_" + str(r, "name"), true, SourceType.IMPORTED);
			labels++;
			int sz = r.has("size") ? r.get("size").getAsInt() : 4;
			try {
				Listing l = currentProgram.getListing();
				l.clearCodeUnits(a, a.add(sz - 1), false);
				if (sz == 4) createDWord(a);
				else if (sz == 2) createWord(a);
				else if (sz == 1) createByte(a);
			} catch (Exception ex) {
				// overlapping registers in the SVD: the label is enough
			}
		}
	}

	private void importAccesses(JsonObject f, boolean thumb) throws Exception {
		Address fa = toAddr(hex(f, "address"));
		String fname = str(f, "name");
		if (fname != null && currentProgram.getMemory().getBlock(fa) != null) {
			Function fn = functionAt(fa, thumb);
			if (fn != null && fn.getSymbol().getSource() == SourceType.DEFAULT) fn.setName(fname, SourceType.IMPORTED);
		}
		List<String> touched = new ArrayList<>();
		for (JsonElement e : arr(f, "accesses")) {
			JsonObject x = e.getAsJsonObject();
			Address pc = toAddr(hex(x, "pc"));
			Address reg = toAddr(hex(x, "address"));
			boolean write = "write".equals(str(x, "access"));
			String regName = str(x, "register");
			String per = str(x, "peripheral");
			String what = per != null ? per + (regName != null ? "." + regName : "") : String.format("0x%08x", reg.getOffset());
			if (currentProgram.getMemory().getBlock(pc) != null) {
				currentProgram.getReferenceManager().addMemoryReference(pc, reg, write ? RefType.WRITE : RefType.READ, SourceType.IMPORTED, 0);
				refs++;
				String v = write && x.has("value") && !x.get("value").isJsonNull() ? " = " + str(x, "value") : "";
				String c = (write ? "writes " : "reads ") + what + v;
				String old = getEOLComment(pc);
				if (old == null || !old.contains(c)) setEOLComment(pc, old == null ? c : old + "; " + c);
			}
			if (!touched.contains(what)) touched.add(what);
		}
		if (!touched.isEmpty() && currentProgram.getMemory().getBlock(fa) != null) {
			String old = getPlateComment(fa);
			String c = "ladybug triage: touches " + String.join(", ", touched);
			setPlateComment(fa, old == null ? c : old + "\n" + c);
		}
	}

	// drcov: "DRCOV VERSION: 2" ... "Module Table: version 2, count N",
	// "Columns: id, base, end, entry, path", N rows, "BB Table: M bbs", then
	// M x {u32 start from the module's base, u16 size, u16 module}.
	private void importCoverage(File f) throws IOException {
		byte[] data = Files.readAllBytes(f.toPath());
		int pos = 0;
		List<Long> bases = new ArrayList<>();
		int count = -1;
		while (pos < data.length) {
			int nl = pos;
			while (nl < data.length && data[nl] != '\n') nl++;
			String line = new String(data, pos, nl - pos, StandardCharsets.UTF_8).trim();
			pos = nl + 1;
			if (line.startsWith("BB Table:")) {
				count = Integer.parseInt(line.replaceAll("[^0-9]", ""));
				break;
			}
			String[] parts = line.split(",\\s*");
			if (parts.length >= 5 && parts[0].matches("\\d+")) bases.add(Long.decode(parts[1]));
		}
		if (count < 0) {
			printerr("ladybug: " + f + " is not a drcov file");
			return;
		}
		ByteBuffer bb = ByteBuffer.wrap(data, pos, data.length - pos).order(ByteOrder.LITTLE_ENDIAN);
		AddressSet set = new AddressSet();
		for (int i = 0; i < count && bb.remaining() >= 8; i++) {
			long start = bb.getInt() & 0xffffffffL;
			int size = bb.getShort() & 0xffff;
			int mod = bb.getShort() & 0xffff;
			if (mod >= bases.size()) continue;
			Address a = toAddr(bases.get(mod) + start);
			if (currentProgram.getMemory().getBlock(a) == null) continue;
			createBookmark(a, "ladybug coverage", "ran (" + size + " bytes)");
			set.add(a, a.add(Math.max(size, 1) - 1));
			covered++;
		}
		ColorizingService cs = state.getTool() != null ? state.getTool().getService(ColorizingService.class) : null;
		if (cs != null) cs.setBackgroundColor(set, new java.awt.Color(0x9f, 0xe0, 0x9f));
	}

	private static JsonArray arr(JsonObject o, String k) {
		return o.has(k) && o.get(k).isJsonArray() ? o.getAsJsonArray(k) : new JsonArray();
	}

	private static String str(JsonObject o, String k) {
		return o.has(k) && !o.get(k).isJsonNull() ? o.get(k).getAsString() : null;
	}

	private static long hex(JsonObject o, String k) {
		return Long.decode(o.get(k).getAsString());
	}
}
