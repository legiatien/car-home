// © 2026 legiatien97 + AI — Car Home. Phát hành theo giấy phép GNU GPL-3.0 (xem tệp LICENSE).
package vn.carhome.launcher;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Log;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * KÍCH HOẠT Car Home theo MÃ XE qua máy chủ MinAI (2026-11-28, chủ xe: "kích hoạt qua server và dữ liệu MinAI không trùng nhau").
 * Mỗi xe một mã xe (chính là mã MinAI): máy chủ GẮN mã với xe đầu tiên dùng nó → mã không dùng được cho xe thứ hai, dữ liệu MinAI
 * của mỗi xe đi theo mã riêng nên không lẫn nhau.
 *
 *   POST {gốc MinAI}/activate   Authorization: Bearer <mã xe>
 *        {"device":"<dấu xe>","app":"carhome","version":46,"version_name":"0.46","model":"..."}
 *   200 {"ok":true}                                   → đã kích hoạt
 *   401 / 403 {"ok":false,"error":"unauthorized" | "used_elsewhere" | "revoked"}  → từ chối
 *   400 bad_request / 429 rate_limited / lỗi lạ      → coi như lỗi mạng, KHÔNG khoá
 *   404                                               → máy chủ CHƯA có chức năng kích hoạt → chưa khoá (để Car Home không chết trước khi máy chủ làm xong)
 *   lỗi mạng / 5xx                                    → không đổi gì
 * "Dấu xe" = SHA-256("carhome:" + ANDROID_ID), 32 ký tự đầu — không gửi ANDROID_ID gốc. Mã xe không ghi ra nhật ký.
 *
 * Luật phía xe:
 *  - ĐÃ kích hoạt: chạy được tối đa 30 ngày không nối được máy chủ; mỗi 24 giờ có mạng thì hỏi lại một lần (máy chủ thu hồi → khoá).
 *  - CHƯA kích hoạt: xe đã có mã từ trước (bản nâng cấp) → cho chạy 7 ngày trong lúc tự kích hoạt; còn lại → màn "Kích hoạt Car Home".
 *  - Bị từ chối → khoá màn hình chính (ActivationActivity). Khoá chỉ chặn màn hình chính Car Home, không đụng gì tới hệ thống xe;
 *    màn khoá luôn có nút về màn hình gốc của hãng.
 *  - 28/11 (chủ xe chốt): "cập nhật Car Home xong là phải nhập mã mới dùng được, mã tôi cấp" → xe CHƯA từng có mã (cài mới, hoặc đang
 *    chạy bản rút gọn / chia sẻ) KHÔNG có đường nào chạy khi chưa kích hoạt, kể cả lúc máy chủ chưa có /activate (404).
 *    Chỉ xe ĐÃ có mã từ trước khi lên bản này ("xe cũ", vd. xe của chủ) mới được chạy tiếp khi máy chủ trả 404 / trong 7 ngày ân hạn.
 *  - Bản chia sẻ (LITE) cũng phải kích hoạt; nó không có địa chỉ MinAI nên dùng địa chỉ ACT_BASE chỉ cho việc kích hoạt.
 */
final class Activation {
    private static final String TAG = "CarHomeKichHoat";
    static final int NONE = 0, OK = 1, DENIED = 2;
    private static final long DAY = 24 * 60 * 60_000L, OFFLINE_OK_MS = 30 * DAY, RECHECK_MS = DAY, GRACE_MS = 7 * DAY;
    private static final String K_STATE = "act_state", K_LAST = "act_last_ok", K_ERR = "act_error", K_SINCE = "act_since",
            K_UNSUP = "act_unsupported", K_TRIED = "act_last_try", K_LEGACY = "act_legacy";
    private static final String ACT_BASE = "https://minai.shoptq.vn/minai/v1";

    /** Gốc máy chủ dùng để kích hoạt (bản chia sẻ không có gốc MinAI). */
    static String base(Context c) { String b = MinAiServer.base(c); return b == null || b.isEmpty() ? ACT_BASE : b; }

    /** Lần đầu bản có kích hoạt chạy trên xe: ghi lại xe này đã có mã từ trước chưa ("xe cũ"). */
    private static void firstRun(Context c, SharedPreferences s) {
        if (s.getLong(K_SINCE, 0) != 0) return;
        s.edit().putLong(K_SINCE, System.currentTimeMillis()).putBoolean(K_LEGACY, MinAiServer.configured(c)).apply();
    }

    interface Done { void done(boolean allowed, String message); }

    private Activation() {}

    private static SharedPreferences p(Context c) { return c.getSharedPreferences("carhome", Context.MODE_PRIVATE); }

    static int state(Context c) { return p(c).getInt(K_STATE, NONE); }

    /** Dấu riêng của xe gửi lên máy chủ (không phải ANDROID_ID gốc). */
    static String device(Context c) {
        try {
            String id = android.provider.Settings.Secure.getString(c.getContentResolver(), android.provider.Settings.Secure.ANDROID_ID);
            byte[] h = java.security.MessageDigest.getInstance("SHA-256").digest(("carhome:" + id).getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 16; i++) sb.append(String.format("%02x", h[i]));
            return sb.toString();
        } catch (Exception e) { return "unknown"; }
    }

    /** Màn hình chính Car Home có được chạy không. */
    static boolean allowed(Context c) {
        SharedPreferences s = p(c);
        long now = System.currentTimeMillis();
        firstRun(c, s);
        int st = s.getInt(K_STATE, NONE);
        if (st == DENIED) return false;
        if (st == OK) { long age = now - s.getLong(K_LAST, 0); return age < OFFLINE_OK_MS; } // đồng hồ lùi (age âm) vẫn cho chạy
        if (!s.getBoolean(K_LEGACY, false) || !MinAiServer.configured(c)) return false;       // xe chưa từng có mã: phải kích hoạt thật
        if (s.getBoolean(K_UNSUP, false)) return true;                                        // xe cũ + máy chủ chưa có kích hoạt
        return Math.abs(now - s.getLong(K_SINCE, now)) < GRACE_MS;                            // xe cũ: 7 ngày ân hạn
    }

    /** Câu giải thích cho màn Kích hoạt / Cài đặt. */
    static String describe(Context c) {
        SharedPreferences s = p(c);
        int st = s.getInt(K_STATE, NONE);
        if (st == OK) {
            long days = Math.max(0, (OFFLINE_OK_MS - (System.currentTimeMillis() - s.getLong(K_LAST, 0))) / DAY);
            return allowed(c) ? "Đã kích hoạt. Không có mạng vẫn dùng được thêm " + days + " ngày."
                    : "Đã quá 30 ngày chưa nối được máy chủ. Bật mạng rồi bấm Kích hoạt.";
        }
        if (st == DENIED) return errorText(s.getString(K_ERR, ""));
        if (s.getBoolean(K_UNSUP, false)) return s.getBoolean(K_LEGACY, false) && MinAiServer.configured(c)
                ? "Máy chủ chưa bật chức năng kích hoạt: xe đã có mã từ trước nên vẫn chạy."
                : "Máy chủ chưa bật chức năng kích hoạt nên chưa kích hoạt được. Báo chủ Car Home.";
        if (!MinAiServer.configured(c)) return "Chưa kích hoạt. Nhập mã xe (8 ký tự) do chủ Car Home cấp.";
        return "Đang chờ kích hoạt với máy chủ (cần có mạng).";
    }

    static String errorText(String e) {
        switch (e == null ? "" : e) {
            case "unauthorized": return "Mã xe không đúng.";
            case "used_elsewhere": return "Mã xe này đã kích hoạt cho một xe khác. Mỗi xe cần một mã riêng.";
            case "revoked": return "Mã xe này đã bị thu hồi.";
            case "no_code": return "Chưa nhập mã xe.";
            default: return "Máy chủ từ chối kích hoạt (" + e + ").";
        }
    }

    /** Tới hạn hỏi lại máy chủ chưa (24 giờ một lần; chưa kích hoạt thì 2 phút một lần). */
    static boolean due(Context c) {
        SharedPreferences s = p(c);
        long since = Math.abs(System.currentTimeMillis() - s.getLong(K_TRIED, 0));
        return since > (s.getInt(K_STATE, NONE) == OK ? RECHECK_MS : 2 * 60_000L);
    }

    /** Hỏi máy chủ trên luồng phụ; done (có thể null) gọi trên luồng chính. */
    static void checkAsync(Context ctx, Done done) {
        final Context c = ctx.getApplicationContext();
        final android.os.Handler ui = new android.os.Handler(android.os.Looper.getMainLooper());
        new Thread(() -> {
            String msg = check(c);
            if (done != null) ui.post(() -> done.done(allowed(c), msg));
        }, "CarHomeKichHoat").start();
    }

    /** Hỏi máy chủ (chặn luồng). Trả câu báo cho người dùng. */
    static synchronized String check(Context c) {
        SharedPreferences s = p(c);
        firstRun(c, s);
        s.edit().putLong(K_TRIED, System.currentTimeMillis()).apply();
        HttpURLConnection h = null;
        try {
            h = (HttpURLConnection) new URL(base(c) + "/activate").openConnection();
            h.setRequestMethod("POST");
            h.setConnectTimeout(6000);
            h.setReadTimeout(12000);
            h.setDoOutput(true);
            h.setRequestProperty("Accept", "application/json");
            h.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            if (MinAiServer.configured(c)) h.setRequestProperty("Authorization", "Bearer " + MinAiServer.token(c));
            byte[] body = new JSONObject().put("device", device(c)).put("app", "carhome").put("version", BuildConfig.VERSION_CODE)
                    .put("version_name", BuildConfig.VERSION_NAME).put("model", android.os.Build.MODEL).toString().getBytes(StandardCharsets.UTF_8);
            try (OutputStream o = h.getOutputStream()) { o.write(body); }
            int code = h.getResponseCode();
            String txt = read(code < 400 ? h.getInputStream() : h.getErrorStream());
            JSONObject j;
            try { j = new JSONObject(txt); } catch (Exception e) { j = null; }
            if (code == 404) { // máy chủ chưa có đường /activate
                if (s.getInt(K_STATE, NONE) != OK) s.edit().putBoolean(K_UNSUP, true).apply();
                Log.i(TAG, "máy chủ chưa có kích hoạt (mã " + code + ")");
                return describe(c);
            }
            if (code >= 500 || j == null) { Log.i(TAG, "máy chủ trả lời lạ (mã " + code + "), giữ nguyên"); return "Máy chủ trả lời không đúng (" + code + "), thử lại sau."; } // lỗi máy chủ / trang chặn mạng: không đổi gì
            if (code == 200 && j.optBoolean("ok")) {
                s.edit().putInt(K_STATE, OK).putLong(K_LAST, System.currentTimeMillis()).putString(K_ERR, "").putBoolean(K_UNSUP, false).apply();
                Log.i(TAG, "đã kích hoạt (dấu xe " + device(c).substring(0, 6) + "…)");
                return describe(c);
            }
            String err = j.optString("error", code == 401 ? "unauthorized" : "http_" + code);
            // Chỉ 3 câu từ chối rõ ràng của máy chủ mới khoá. 400 bad_request, 429 rate_limited (máy chủ đang chặn dò mã) và mọi lỗi lạ
            // khác coi như lỗi mạng: không đổi trạng thái (Windows chốt 28/11).
            boolean denial = (code == 401 || code == 403) && ("unauthorized".equals(err) || "used_elsewhere".equals(err) || "revoked".equals(err));
            if (!denial) { Log.i(TAG, "máy chủ trả " + code + " " + err + ", giữ nguyên"); return code == 429 ? "Máy chủ đang bận, thử lại sau ít phút." : "Máy chủ trả lời không đúng (" + code + "), thử lại sau."; }
            if (!MinAiServer.configured(c)) { // chưa nhập mã: chưa phải bị từ chối, chỉ là chưa kích hoạt
                s.edit().putInt(K_STATE, NONE).putBoolean(K_UNSUP, false).putString(K_ERR, "no_code").apply();
                return describe(c);
            }
            s.edit().putInt(K_STATE, DENIED).putString(K_ERR, err).putBoolean(K_UNSUP, false).apply();
            Log.w(TAG, "máy chủ từ chối: " + err);
            return errorText(err);
        } catch (Exception e) {
            Log.i(TAG, "không hỏi được máy chủ: " + e.getClass().getSimpleName());
            return "Không nối được máy chủ. Kiểm tra mạng của xe rồi thử lại.";
        } finally {
            if (h != null) h.disconnect();
        }
    }

    private static String read(InputStream in) throws java.io.IOException {
        if (in == null) return "";
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] b = new byte[4096];
        for (int n; (n = in.read(b)) > 0 && o.size() < 65536; ) o.write(b, 0, n);
        return o.toString("UTF-8");
    }

    /** Chỉ để thử: xoá trạng thái kích hoạt (không xoá mã xe). */
    static void reset(Context c) {
        p(c).edit().remove(K_STATE).remove(K_LAST).remove(K_ERR).remove(K_SINCE).remove(K_UNSUP).remove(K_TRIED).remove(K_LEGACY).apply();
    }
}
