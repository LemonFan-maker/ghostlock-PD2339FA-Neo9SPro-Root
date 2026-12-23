package com.pd2339.oneclick;

import android.app.Activity;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import moe.shizuku.server.IRemoteProcess;
import moe.shizuku.server.IShizukuService;
import rikka.shizuku.Shizuku;

public class MainActivity extends Activity {
    private static final int REQ = 1001;
    private static final String TMP = "/data/local/tmp";
    private static final String XPROBE = TMP + "/xprobe32";
    private static final String KO_BASE = TMP + "/kernelsu-base-6172.ko";

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService exec = Executors.newSingleThreadExecutor();
    private final Shizuku.OnRequestPermissionResultListener permListener =
            (requestCode, grantResult) -> refreshUi();

    private TextView status;
    private TextView log;
    private ScrollView scroll;
    private Button reqBtn;
    private Button runBtn;

    private static final class CmdResult {
        final int rc;
        final String out;

        CmdResult(int rc, String out) {
            this.rc = rc;
            this.out = out;
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildUi();

        reqBtn.setOnClickListener(v -> {
            try {
                Shizuku.requestPermission(REQ);
                append("[app] 已发出 Shizuku 权限请求");
            } catch (Throwable t) {
                append("[app] requestPermission 失败: " + Log.getStackTraceString(t));
            }
        });

        runBtn.setOnClickListener(v -> {
            if (!isReady()) return;
            runBtn.setEnabled(false);
            exec.execute(this::chain);
        });

        try {
            Shizuku.addRequestPermissionResultListener(permListener);
        } catch (Throwable t) {
            append("[app] Shizuku 初始化失败: " + Log.getStackTraceString(t));
        }

        refreshUi();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshUi();
    }

    @Override
    protected void onDestroy() {
        try {
            Shizuku.removeRequestPermissionResultListener(permListener);
        } catch (Throwable ignored) {
        }
        exec.shutdownNow();
        super.onDestroy();
    }

    private void buildUi() {
        float d = getResources().getDisplayMetrics().density;
        int pad = (int) (12 * d);
        int gap = (int) (6 * d);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setFitsSystemWindows(true);
        root.setPadding(pad, pad, pad, pad);
        root.setBackgroundColor(0xFFFFFFFF);

        status = new TextView(this);
        status.setTextSize(14);
        status.setTextColor(0xFF222222);
        status.setText("Shizuku 状态检查中…");

        reqBtn = new Button(this);
        reqBtn.setText("请求 Shizuku 权限");
        Button verifyBtn = new Button(this);
        verifyBtn.setText("验证 shell (id)");
        verifyBtn.setOnClickListener(v -> verifyShell());

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.addView(reqBtn, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        row.addView(verifyBtn, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));

        runBtn = new Button(this);
        runBtn.setText("一键提权 + 加载 KernelSU");

        scroll = new ScrollView(this);
        scroll.setBackgroundColor(0xFF111111);

        log = new TextView(this);
        log.setTextColor(0xFF00FF66);
        log.setTextSize(11);
        log.setTypeface(Typeface.MONOSPACE);
        log.setTextIsSelectable(true);
        log.setPadding(gap, gap, gap, gap);
        log.setText("[console] 就绪\n[console] 需要设备已启动 Shizuku 并授权\n");
        scroll.addView(log, new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT, ScrollView.LayoutParams.WRAP_CONTENT));

        root.addView(status, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        root.addView(row, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        root.addView(runBtn, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        root.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1));

        setContentView(root);
    }

    private boolean ping() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable ignored) {
            return false;
        }
    }

    private boolean granted() {
        try {
            return Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private void refreshUi() {
        boolean p = ping();
        boolean g = p && granted();
        String s;
        if (!p) {
            s = "Shizuku 服务未运行：先用 adb / 无线调试启动 Shizuku";
        } else if (!g) {
            s = "Shizuku 已运行，尚未授权：点“请求 Shizuku 权限”并在弹窗允许";
        } else {
            s = "Shizuku 已授权，可以开始一键提权";
        }
        status.setText(s);
        reqBtn.setEnabled(p && !g);
    }

    private boolean isReady() {
        boolean p = ping();
        boolean g = p && granted();
        append("[app] shizuku ping=" + p + " granted=" + g);
        if (!p) append("[app] Shizuku 服务未运行，请先启动 Shizuku");
        else if (!g) append("[app] 未授权，请先点“请求 Shizuku 权限”");
        return p && g;
    }

    private void append(String line) {
        ui.post(() -> {
            log.append(line);
            if (line.isEmpty() || line.charAt(line.length() - 1) != '\n') log.append("\n");
            scroll.post(() -> scroll.fullScroll(View.FOCUS_DOWN));
        });
    }

    private void appendStream(String chunk) {
        ui.post(() -> {
            log.append(chunk);
            scroll.post(() -> scroll.fullScroll(View.FOCUS_DOWN));
        });
    }

    private IShizukuService service() {
        IShizukuService svc = IShizukuService.Stub.asInterface(Shizuku.getBinder());
        if (svc == null) throw new IllegalStateException("Shizuku binder not available");
        return svc;
    }

    private void pump(ParcelFileDescriptor pfd, ByteArrayOutputStream cap) {
        try (InputStream in = new ParcelFileDescriptor.AutoCloseInputStream(pfd)) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                if (cap != null) {
                    synchronized (cap) {
                        cap.write(buf, 0, n);
                    }
                }
                appendStream(new String(buf, 0, n, StandardCharsets.UTF_8));
            }
        } catch (Throwable t) {
            append("[pump] " + t);
        }
    }

    private CmdResult runCmd(String shellCmd, byte[] stdin, boolean capture) throws Exception {
        IShizukuService svc = service();
        IRemoteProcess rp = svc.newProcess(new String[]{"sh", "-c", shellCmd}, null, TMP);
        ParcelFileDescriptor outPfd = rp.getOutputStream();
        ParcelFileDescriptor inPfd = rp.getInputStream();
        ParcelFileDescriptor errPfd = rp.getErrorStream();

        ByteArrayOutputStream cap = capture ? new ByteArrayOutputStream() : null;
        Thread tOut = new Thread(() -> pump(inPfd, cap));
        Thread tErr = new Thread(() -> pump(errPfd, cap));
        tOut.start();
        tErr.start();

        try (OutputStream os = new ParcelFileDescriptor.AutoCloseOutputStream(outPfd)) {
            if (stdin != null && stdin.length > 0) {
                os.write(stdin);
                os.flush();
            }
        }

        tOut.join();
        tErr.join();
        int rc = rp.waitFor();
        String out = "";
        if (cap != null) {
            synchronized (cap) {
                out = cap.toString(StandardCharsets.UTF_8.name());
            }
        }
        return new CmdResult(rc, out);
    }

    private void pushAsset(String assetName, String remotePath, String mode) throws Exception {
        append("[app] 推送 " + assetName + " -> " + remotePath);
        InputStream is = getAssets().open(assetName);
        try {
            IShizukuService svc = service();
            String cmd = "cat > '" + remotePath + "' && chmod " + mode + " '" + remotePath + "'";
            IRemoteProcess rp = svc.newProcess(new String[]{"sh", "-c", cmd}, null, TMP);
            ParcelFileDescriptor outPfd = rp.getOutputStream();
            ParcelFileDescriptor inPfd = rp.getInputStream();
            ParcelFileDescriptor errPfd = rp.getErrorStream();

            Thread tOut = new Thread(() -> pump(inPfd, null));
            Thread tErr = new Thread(() -> pump(errPfd, null));
            tOut.start();
            tErr.start();

            long total = 0;
            try (OutputStream os = new ParcelFileDescriptor.AutoCloseOutputStream(outPfd)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = is.read(buf)) > 0) {
                    os.write(buf, 0, n);
                    total += n;
                }
                os.flush();
            }

            tOut.join();
            tErr.join();
            int rc = rp.waitFor();
            append("[app] push " + assetName + " bytes=" + total + " rc=" + rc);
            if (rc != 0) throw new IllegalStateException("push failed rc=" + rc);
        } finally {
            is.close();
        }
    }

    private void verifyShell() {
        if (!isReady()) return;
        exec.execute(() -> {
            try {
                append("[verify] 通过 Shizuku 执行: id; getenforce; boot_id");
                CmdResult r = runCmd("id; getenforce; cat /proc/sys/kernel/random/boot_id", null, false);
                append("[verify] exit=" + r.rc);
            } catch (Throwable t) {
                append("[verify] ERROR: " + Log.getStackTraceString(t));
            }
        });
    }

    private void chain() {
        try {
            append("[app] === 检查 KernelSU 状态 ===");
            CmdResult pre = runCmd(
                    "if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then "
                            + "/system/bin/su -c id 2>/dev/null; fi",
                    null, true);
            if (pre.out.contains("uid=0(root)")) {
                append("[app] KernelSU 已在本 boot 生效，跳过提权");
                append("[app] exit=" + pre.rc);
                return;
            }

            append("[app] === 1/4 推送 xprobe32 ===");
            pushAsset("xprobe32", XPROBE, "755");
            append("[app] === 2/4 推送基础 ko ===");
            pushAsset("kernelsu-base-6172.ko", KO_BASE, "644");
            append("[app] === sync ===");
            CmdResult sync = runCmd("sync", null, false);
            append("[app] sync exit=" + sync.rc);

            append("[app] === 3/4 运行 xprobe32 (0 x6 300 24 128) ===");
            CmdResult ex = runCmd("cd /data/local/tmp && ./xprobe32 0 x6 300 24 128", null, false);
            append("[app] xprobe32 exit=" + ex.rc);

            append("[app] === 4/4 验证 root ===");
            CmdResult post = runCmd(
                    "/system/bin/su -c 'id; getenforce' 2>&1; echo '---'; "
                            + "cat /proc/modules | grep '^kernelsu '",
                    null, true);
            if (post.out.contains("uid=0(root)") && post.out.contains("kernelsu ")) {
                append("[app] SUCCESS: 提权成功且 KernelSU 已加载");
            } else {
                append("[app] FAIL: 未检测到 root 或 kernelsu 模块 exit=" + post.rc);
            }
        } catch (Throwable t) {
            append("[app] ERROR: " + Log.getStackTraceString(t));
        } finally {
            ui.post(() -> runBtn.setEnabled(true));
        }
    }
}
