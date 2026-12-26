//@category CTF
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

public class QueryCTFAgent extends GhidraScript {
    private static String jsonEscape(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '"': sb.append("\\\""); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append("\"");
        return sb.toString();
    }

    private Address resolveAddress(String target) {
        if (target == null || target.isEmpty()) {
            return null;
        }
        String clean = target.trim();
        try {
            if (clean.startsWith("0x") || clean.startsWith("0X")) {
                return currentProgram.getAddressFactory().getAddress(clean.substring(2));
            }
            Address parsed = currentProgram.getAddressFactory().getAddress(clean);
            if (parsed != null) {
                return parsed;
            }
        } catch (Exception ignored) {
        }
        SymbolIterator syms = currentProgram.getSymbolTable().getSymbols(clean);
        if (syms.hasNext()) {
            return syms.next().getAddress();
        }
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            Function fn = it.next();
            if (fn.getName().equalsIgnoreCase(clean)) {
                return fn.getEntryPoint();
            }
        }
        return null;
    }

    private Function resolveFunction(String target) {
        Address addr = resolveAddress(target);
        if (addr != null) {
            Function fn = currentProgram.getFunctionManager().getFunctionAt(addr);
            if (fn != null) {
                return fn;
            }
            fn = currentProgram.getFunctionManager().getFunctionContaining(addr);
            if (fn != null) {
                return fn;
            }
        }
        String clean = target == null ? "" : target.trim();
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            Function fn = it.next();
            if (fn.getName().equals(clean) || fn.getName().equalsIgnoreCase(clean)) {
                return fn;
            }
        }
        return null;
    }

    private String listFunctionsJson(String query, int limit) {
        Pattern pat = (query == null || query.isEmpty()) ? null : Pattern.compile(query, Pattern.CASE_INSENSITIVE);
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        List<String> items = new ArrayList<>();
        int total = 0;
        while (it.hasNext() && !monitor.isCancelled()) {
            Function fn = it.next();
            if (pat != null && !pat.matcher(fn.getName()).find()) {
                continue;
            }
            total++;
            if (items.size() >= limit) {
                continue;
            }
            items.add("{"
                + "\"address\":" + jsonEscape("0x" + fn.getEntryPoint().toString())
                + ",\"name\":" + jsonEscape(fn.getName())
                + ",\"size\":" + fn.getBody().getNumAddresses()
                + ",\"parameter_count\":" + fn.getParameterCount()
                + ",\"return_type\":" + jsonEscape(fn.getReturnType().toString())
                + ",\"is_thunk\":" + (fn.isThunk() ? "true" : "false")
                + ",\"is_external\":" + (fn.isExternal() ? "true" : "false")
                + "}");
        }
        return "{"
            + "\"action\":\"list_functions\""
            + ",\"binary\":" + jsonEscape(currentProgram.getExecutablePath())
            + ",\"count\":" + total
            + ",\"functions\":[" + String.join(",", items) + "]"
            + "}";
    }

    private String decompileJson(String target) {
        Function fn = resolveFunction(target);
        if (fn == null) {
            return "{\"action\":\"decompile\",\"error\":" + jsonEscape("Function not found: " + target) + "}";
        }
        DecompInterface decompiler = new DecompInterface();
        String code = "";
        try {
            decompiler.setOptions(new DecompileOptions());
            decompiler.openProgram(currentProgram);
            DecompileResults res = decompiler.decompileFunction(fn, 45, monitor);
            if (res != null && res.getDecompiledFunction() != null) {
                code = res.getDecompiledFunction().getC();
            }
        } finally {
            decompiler.dispose();
        }
        List<String> callers = new ArrayList<>();
        for (Function caller : fn.getCallingFunctions(monitor)) {
            callers.add(jsonEscape(caller.getName() + "@0x" + caller.getEntryPoint().toString()));
        }
        List<String> callees = new ArrayList<>();
        for (Function callee : fn.getCalledFunctions(monitor)) {
            callees.add(jsonEscape(callee.getName() + "@0x" + callee.getEntryPoint().toString()));
        }
        return "{"
            + "\"action\":\"decompile\""
            + ",\"address\":" + jsonEscape("0x" + fn.getEntryPoint().toString())
            + ",\"name\":" + jsonEscape(fn.getName())
            + ",\"signature\":" + jsonEscape(fn.getSignature().toString())
            + ",\"size\":" + fn.getBody().getNumAddresses()
            + ",\"callers\":[" + String.join(",", callers) + "]"
            + ",\"callees\":[" + String.join(",", callees) + "]"
            + ",\"decompiled_c\":" + jsonEscape(code)
            + "}";
    }

    private String xrefsJson(String target, int limit) {
        Address addr = resolveAddress(target);
        if (addr == null) {
            return "{\"action\":\"xrefs\",\"error\":" + jsonEscape("Target not found: " + target) + "}";
        }
        List<String> toRefs = new ArrayList<>();
        ReferenceIterator toIt = currentProgram.getReferenceManager().getReferencesTo(addr);
        while (toIt.hasNext() && toRefs.size() < limit) {
            Reference ref = toIt.next();
            Function fromFn = currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            toRefs.add("{"
                + "\"from_addr\":" + jsonEscape("0x" + ref.getFromAddress().toString())
                + ",\"from_function\":" + jsonEscape(fromFn != null ? fromFn.getName() : null)
                + ",\"ref_type\":" + jsonEscape(ref.getReferenceType().toString())
                + "}");
        }
        List<String> fromRefs = new ArrayList<>();
        Function fn = currentProgram.getFunctionManager().getFunctionAt(addr);
        if (fn != null) {
            Set<String> seen = new LinkedHashSet<>();
            for (Address cur : fn.getBody().getAddresses(true)) {
                if (fromRefs.size() >= limit) {
                    break;
                }
                for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(cur)) {
                    if (fromRefs.size() >= limit) {
                        break;
                    }
                    String toAddrStr = "0x" + ref.getToAddress().toString();
                    String key = toAddrStr + ":" + ref.getReferenceType().toString();
                    if (!seen.add(key)) {
                        continue;
                    }
                    Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(ref.getToAddress());
                    fromRefs.add("{"
                        + "\"to_addr\":" + jsonEscape(toAddrStr)
                        + ",\"to_symbol\":" + jsonEscape(sym != null ? sym.getName() : null)
                        + ",\"ref_type\":" + jsonEscape(ref.getReferenceType().toString())
                        + "}");
                }
            }
        } else {
            for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(addr)) {
                if (fromRefs.size() >= limit) {
                    break;
                }
                Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(ref.getToAddress());
                fromRefs.add("{"
                    + "\"to_addr\":" + jsonEscape("0x" + ref.getToAddress().toString())
                    + ",\"to_symbol\":" + jsonEscape(sym != null ? sym.getName() : null)
                    + ",\"ref_type\":" + jsonEscape(ref.getReferenceType().toString())
                    + "}");
            }
        }
        return "{"
            + "\"action\":\"xrefs\""
            + ",\"target\":" + jsonEscape(target)
            + ",\"address\":" + jsonEscape("0x" + addr.toString())
            + ",\"to_refs\":[" + String.join(",", toRefs) + "]"
            + ",\"from_refs\":[" + String.join(",", fromRefs) + "]"
            + "}";
    }

    private String stringsSearchJson(String query, int limit) {
        Pattern pat = (query == null || query.isEmpty()) ? null : Pattern.compile(query, Pattern.CASE_INSENSITIVE);
        DataIterator it = currentProgram.getListing().getDefinedData(true);
        List<String> items = new ArrayList<>();
        while (it.hasNext() && items.size() < limit && !monitor.isCancelled()) {
            Data data = it.next();
            if (!data.hasStringValue()) {
                continue;
            }
            Object valObj = data.getValue();
            if (valObj == null) {
                continue;
            }
            String value = valObj.toString();
            if (pat != null && !pat.matcher(value).find()) {
                continue;
            }
            List<String> xrefs = new ArrayList<>();
            ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(data.getAddress());
            while (refs.hasNext() && xrefs.size() < 20) {
                Reference ref = refs.next();
                Function fn = currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress());
                xrefs.add("{"
                    + "\"from_addr\":" + jsonEscape("0x" + ref.getFromAddress().toString())
                    + ",\"from_function\":" + jsonEscape(fn != null ? fn.getName() : null)
                    + "}");
            }
            items.add("{"
                + "\"address\":" + jsonEscape("0x" + data.getAddress().toString())
                + ",\"value\":" + jsonEscape(value)
                + ",\"xrefs\":[" + String.join(",", xrefs) + "]"
                + "}");
        }
        return "{"
            + "\"action\":\"strings_search\""
            + ",\"query\":" + jsonEscape(query)
            + ",\"count\":" + items.size()
            + ",\"strings\":[" + String.join(",", items) + "]"
            + "}";
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException("Usage: QueryCTFAgent.java <action> <output_json> [query] [limit]");
        }
        String action = args[0].trim();
        File outputFile = new File(args[1]);
        String query = args.length >= 3 ? args[2] : "";
        int limit = 100;
        if (args.length >= 4) {
            try {
                limit = Math.max(1, Integer.parseInt(args[3]));
            } catch (NumberFormatException ignored) {
            }
        }
        File parent = outputFile.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new RuntimeException("Cannot create output directory: " + parent);
        }

        String json;
        switch (action) {
            case "list_functions":
                json = listFunctionsJson(query, limit);
                break;
            case "decompile":
                json = decompileJson(query);
                break;
            case "xrefs":
                json = xrefsJson(query, limit);
                break;
            case "strings_search":
                json = stringsSearchJson(query, limit);
                break;
            default:
                throw new IllegalArgumentException("Unsupported action: " + action);
        }
        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile, StandardCharsets.UTF_8))) {
            out.println(json);
        }
        println("Ghidra query " + action + " written to " + outputFile.getAbsolutePath());
    }
}
