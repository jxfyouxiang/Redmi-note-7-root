package com.kgslsu.manager;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Pure-Java helper for the root-daemon <-> manager file protocol.
 *
 * <pre>
 *   /data/local/tmp/kgslsu/req.&lt;token&gt;   key=value lines written by the daemon
 *   /data/local/tmp/kgslsu/ans.&lt;token&gt;   answer written by this app
 * </pre>
 *
 * The directory is created (0777) by the root-side daemon. The app only uses
 * plain FileInputStream / FileOutputStream on that absolute path. No Android
 * framework classes are referenced here, so the same code can be unit-tested
 * on a desktop JVM.
 */
public final class RequestFiles {

    /** Length of the per-request token: 32 hex characters (16 random bytes). */
    public static final int TOKEN_LENGTH = 32;

    /** Hard cap for reading req.<token>; real requests are only a few KiB. */
    public static final int MAX_REQUEST_BYTES = 64 * 1024;

    /** Absolute directory shared with the daemon. */
    public static final File DEFAULT_DIR = new File("/data/local/tmp/kgslsu");

    private RequestFiles() {
    }

    /** True only for exactly 32 characters from [0-9a-fA-F]. */
    public static boolean isValidToken(String token) {
        if (token == null || token.length() != TOKEN_LENGTH) {
            return false;
        }
        for (int i = 0; i < TOKEN_LENGTH; i++) {
            char c = token.charAt(i);
            boolean digit = c >= '0' && c <= '9';
            boolean lower = c >= 'a' && c <= 'f';
            boolean upper = c >= 'A' && c <= 'F';
            if (!digit && !lower && !upper) {
                return false;
            }
        }
        return true;
    }

    public static File requestFile(File dir, String token) {
        return new File(dir, "req." + token);
    }

    public static File answerFile(File dir, String token) {
        return new File(dir, "ans." + token);
    }

    /**
     * Reads req.&lt;token&gt; and returns its key=value pairs (first occurrence wins,
     * keys/values are taken verbatim, a trailing CR is stripped).
     *
     * Returns an empty map when the token is invalid, the file is missing or
     * unreadable, or it contains no "key=value" line. An empty command value
     * ("command=\n") is kept as an empty string.
     */
    public static Map<String, String> readRequest(File dir, String token) {
        if (!isValidToken(token)) {
            return new LinkedHashMap<>();
        }
        File file = requestFile(dir, token);
        if (!file.isFile()) {
            return new LinkedHashMap<>();
        }
        byte[] buffer = new byte[MAX_REQUEST_BYTES];
        int length = 0;
        try (FileInputStream in = new FileInputStream(file)) {
            while (length < buffer.length) {
                int read = in.read(buffer, length, buffer.length - length);
                if (read < 0) {
                    break;
                }
                length += read;
            }
        } catch (IOException e) {
            return new LinkedHashMap<>();
        }
        return parse(new String(buffer, 0, length, StandardCharsets.UTF_8));
    }

    /** Parses the req file text. Visible for the desktop test. */
    static Map<String, String> parse(String text) {
        Map<String, String> result = new LinkedHashMap<>();
        String[] lines = text.split("\n", -1);
        for (String rawLine : lines) {
            String line = rawLine;
            if (line.endsWith("\r")) {
                line = line.substring(0, line.length() - 1);
            }
            if (line.isEmpty()) {
                continue;
            }
            int eq = line.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String key = line.substring(0, eq);
            if (result.containsKey(key)) {
                continue;
            }
            result.put(key, line.substring(eq + 1));
        }
        return result;
    }

    /**
     * Exact answer bytes required by the daemon:
     *   deny                 -> "deny\n"
     *   allow                -> "allow\n"
     *   allow + remember     -> "allow\nremember=1\n"
     */
    public static String answerContent(boolean allow, boolean remember) {
        if (!allow) {
            return "deny\n";
        }
        return remember ? "allow\nremember=1\n" : "allow\n";
    }

    /**
     * Creates/truncates ans.&lt;token&gt; and writes the whole answer in one call.
     * The file is created by this process, so its owner is the manager app's
     * UID, which is what the daemon checks. Callers are responsible for calling
     * this only once per Activity (PromptActivity.answered guards that).
     */
    public static void writeAnswer(File dir, String token, boolean allow, boolean remember)
            throws IOException {
        if (!isValidToken(token)) {
            throw new IOException("invalid token");
        }
        File file = answerFile(dir, token);
        byte[] data = answerContent(allow, remember).getBytes(StandardCharsets.UTF_8);
        try (FileOutputStream out = new FileOutputStream(file, false)) {
            out.write(data);
            out.flush();
            out.getFD().sync();
        }
    }
}
