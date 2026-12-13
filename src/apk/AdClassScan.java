// SPDX-License-Identifier: AGPL-3.0-only
import java.io.File;
import java.io.OutputStream;
import java.io.PrintStream;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.zip.ZipFile;
import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;

class AdClassScan {
    private static final Pattern DISPLAY_NAME = Pattern.compile("[a-zA-Z0-9_.$]{1,220}");
    private static final Pattern DEX_ENTRY = Pattern.compile("classes[0-9]*\\.dex");

    public static void main(String[] arguments) throws Exception {
        PrintStream result = System.out;
        System.setOut(new PrintStream(OutputStream.nullOutputStream()));
        File input = new File(arguments[0]);
        long dexFiles;
        try (ZipFile apk = new ZipFile(input)) {
            dexFiles = apk.stream().filter(entry -> DEX_ENTRY.matcher(entry.getName()).matches()).count();
        }
        JadxArgs options = new JadxArgs();
        options.setInputFile(input);
        options.setThreadsCount(2);
        options.setSkipResources(true);
        options.setSkipFilesSave(true);
        Map<String, Integer> counts = new LinkedHashMap<>();
        Map<String, String> examples = new LinkedHashMap<>();
        for (String prefix : Arrays.copyOfRange(arguments, 1, arguments.length)) {
            counts.put(prefix, 0);
        }
        try (JadxDecompiler jadx = new JadxDecompiler(options)) {
            jadx.load();
            int indexedClasses = 0;
            if (dexFiles > 0) {
                for (var entry : jadx.getClassesWithInners()) {
                    if (entry.getClassNode().isSynthetic()) continue;
                    indexedClasses++;
                    String name = entry.getRawName();
                    for (String prefix : counts.keySet()) {
                        if (name.startsWith(prefix)) {
                            counts.computeIfPresent(prefix, (key, count) -> count + 1);
                            if (DISPLAY_NAME.matcher(name).matches()) {
                                examples.putIfAbsent(prefix, name);
                            }
                        }
                    }
                }
            }
            result.printf("CLASSES\t%d\t%d\t%d%n", dexFiles, indexedClasses, jadx.getErrorsCount());
            for (var entry : counts.entrySet()) {
                if (entry.getValue() > 0) {
                    result.printf("MATCH\t%s\t%d\t%s%n", entry.getKey(), entry.getValue(),
                            examples.getOrDefault(entry.getKey(), ""));
                }
            }
        }
    }
}
