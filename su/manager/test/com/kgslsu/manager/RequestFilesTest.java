package com.kgslsu.manager;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Map;

/**
 * Desktop-only test of the pure-Java file protocol helper (no Android classes,
 * no device). Run with:  bash android/scripts/test-core.sh
 */
public final class RequestFilesTest {

    private static final String TOKEN = "0123456789abcdef0123456789abcdef";
    private static final String TOKEN2 = "fedcba9876543210fedcba9876543210";
    private static int checks;

    private RequestFilesTest() {
    }

    private static void ok(boolean condition, String what) {
        checks++;
        if (!condition) {
            throw new AssertionError("FAILED: " + what);
        }
        System.out.println("ok " + checks + " - " + what);
    }

    private static void eq(Object expected, Object actual, String what) {
        boolean same = expected == null ? actual == null : expected.equals(actual);
        ok(same, what + " (expected=[" + expected + "] actual=[" + actual + "])");
    }

    public static void main(String[] args) throws Exception {
        tokenChecks();
        Path dir = Files.createTempDirectory("kgslsu-protocol-test-");
        File dirFile = dir.toFile();
        try {
            readRequestChecks(dir, dirFile);
            answerChecks(dir, dirFile);
        } finally {
            try (java.util.stream.Stream<Path> stream = Files.list(dir)) {
                stream.forEach(p -> p.toFile().delete());
            }
            dir.toFile().delete();
        }
        System.out.println("ALL " + checks + " CHECKS PASSED");
    }

    private static void tokenChecks() {
        ok(RequestFiles.isValidToken(TOKEN), "32 lowercase hex accepted");
        ok(RequestFiles.isValidToken("0123456789ABCDEF0123456789abcdef"), "32 mixed-case hex accepted");
        ok(!RequestFiles.isValidToken(null), "null token rejected");
        ok(!RequestFiles.isValidToken(""), "empty token rejected");
        ok(!RequestFiles.isValidToken("0123456789abcdef0123456789abcde"), "31-char token rejected");
        ok(!RequestFiles.isValidToken("0123456789abcdef0123456789abcdef0"), "33-char token rejected");
        ok(!RequestFiles.isValidToken("0123456789abcdef0123456789abcdeg"), "non-hex char rejected");
        ok(!RequestFiles.isValidToken("../0123456789abcdef0123456789ab"), "path traversal rejected");
        ok(!RequestFiles.isValidToken(" 0123456789abcdef0123456789abcdef"), "leading space rejected");
    }

    private static void readRequestChecks(Path dir, File dirFile) throws IOException {
        // Missing file / invalid token -> empty map.
        ok(RequestFiles.readRequest(dirFile, TOKEN).isEmpty(), "missing req file -> empty map");
        ok(RequestFiles.readRequest(dirFile, "not-a-token").isEmpty(), "invalid token -> empty map");

        // Normal request (same shape the daemon writes; includes package=).
        String req = "uid=10212\npid=1234\npackage=com.example.app\nprocess=com.example.app\n"
                + "shell=/system/bin/sh\ncommand=id; getenforce\n";
        Files.write(dir.resolve("req." + TOKEN), req.getBytes(StandardCharsets.UTF_8));
        Map<String, String> m = RequestFiles.readRequest(dirFile, TOKEN);
        eq("10212", m.get("uid"), "uid parsed");
        eq("1234", m.get("pid"), "pid parsed");
        eq("com.example.app", m.get("package"), "package parsed");
        eq("com.example.app", m.get("process"), "process parsed");
        eq("/system/bin/sh", m.get("shell"), "shell parsed");
        eq("id; getenforce", m.get("command"), "command parsed");

        // Empty command means interactive shell (value must stay present as "").
        String reqEmpty = "uid=1000\npid=9\nprocess=sh\nshell=/system/bin/sh\ncommand=\n";
        Files.write(dir.resolve("req." + TOKEN2), reqEmpty.getBytes(StandardCharsets.UTF_8));
        Map<String, String> m2 = RequestFiles.readRequest(dirFile, TOKEN2);
        ok(m2.containsKey("command"), "empty command key present");
        eq("", m2.get("command"), "empty command value is empty string");
        eq("sh", m2.get("process"), "process parsed for token2");

        // CRLF, '=' inside command, arbitrary text, malformed lines, duplicates.
        String token3 = "00000000000000000000000000000001";
        String req3 = "uid=1\r\npid=2\r\nnot a pair\r\n=broken\r\n"
                + "command=echo a=b && id\r\nuid=999\r\nunknown=ignored\n";
        Files.write(dir.resolve("req." + token3), req3.getBytes(StandardCharsets.UTF_8));
        Map<String, String> m3 = RequestFiles.readRequest(dirFile, token3);
        eq("1", m3.get("uid"), "first duplicate uid wins");
        eq("echo a=b && id", m3.get("command"), "CRLF stripped and '=' preserved in command");
        eq("ignored", m3.get("unknown"), "unknown keys are kept (daemon may add fields)");
        eq(4, m3.size(), "malformed lines and duplicate key are skipped");

        // UTF-8 text in command.
        String token4 = "00000000000000000000000000000002";
        String req4 = "uid=1\ncommand=echo 你好\n";
        Files.write(dir.resolve("req." + token4), req4.getBytes(StandardCharsets.UTF_8));
        eq("echo 你好", RequestFiles.readRequest(dirFile, token4).get("command"), "UTF-8 command decoded");

        // File without any valid key=value pair -> empty map (activity: invalid request).
        String token5 = "00000000000000000000000000000003";
        Files.write(dir.resolve("req." + token5), "garbage\n".getBytes(StandardCharsets.UTF_8));
        ok(RequestFiles.readRequest(dirFile, token5).isEmpty(), "no key=value -> empty map");

        // Request file is not a regular file.
        Files.createDirectory(dir.resolve("req.00000000000000000000000000000004"));
        ok(RequestFiles.readRequest(dirFile, "00000000000000000000000000000004").isEmpty(),
                "directory instead of req file -> empty map");
    }

    private static void answerChecks(Path dir, File dirFile) throws IOException {
        eq("allow\n", RequestFiles.answerContent(true, false), "allow without remember");
        eq("allow\nremember=1\n", RequestFiles.answerContent(true, true), "allow with remember");
        eq("deny\n", RequestFiles.answerContent(false, false), "deny");
        eq("deny\n", RequestFiles.answerContent(false, true), "deny ignores remember flag");

        // Exact bytes written to ans.<token>.
        RequestFiles.writeAnswer(dirFile, TOKEN, true, false);
        eq("allow\n", new String(Files.readAllBytes(dir.resolve("ans." + TOKEN)), StandardCharsets.UTF_8),
                "ans file bytes: allow");
        ok(Arrays.equals("allow\n".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(dir.resolve("ans." + TOKEN))),
                "ans file bytes are exactly allow\\n");

        RequestFiles.writeAnswer(dirFile, TOKEN, true, true);
        eq("allow\nremember=1\n", new String(Files.readAllBytes(dir.resolve("ans." + TOKEN)), StandardCharsets.UTF_8),
                "ans file bytes: allow + remember");
        ok(Arrays.equals("allow\nremember=1\n".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(dir.resolve("ans." + TOKEN))),
                "ans file bytes are exactly allow\\nremember=1\\n");

        RequestFiles.writeAnswer(dirFile, TOKEN, false, false);
        eq("deny\n", new String(Files.readAllBytes(dir.resolve("ans." + TOKEN)), StandardCharsets.UTF_8),
                "ans file bytes: deny");
        ok(Arrays.equals("deny\n".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(dir.resolve("ans." + TOKEN))),
                "ans file bytes are exactly deny\\n");

        // Answer file path is derived from the token only.
        eq("ans." + TOKEN, RequestFiles.answerFile(dirFile, TOKEN).getName(), "answer file name");

        // Invalid token and missing directory must fail with IOException.
        boolean invalidThrew = false;
        try {
            RequestFiles.writeAnswer(dirFile, "bad", true, false);
        } catch (IOException expected) {
            invalidThrew = true;
        }
        ok(invalidThrew, "writeAnswer rejects invalid token");

        boolean missingDirThrew = false;
        try {
            RequestFiles.writeAnswer(new File(dirFile, "does-not-exist"), TOKEN, true, false);
        } catch (IOException expected) {
            missingDirThrew = true;
        }
        ok(missingDirThrew, "writeAnswer fails cleanly when the daemon dir is absent");
    }
}
