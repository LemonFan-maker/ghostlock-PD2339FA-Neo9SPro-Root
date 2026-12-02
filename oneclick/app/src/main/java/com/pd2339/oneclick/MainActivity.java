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

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService exec = Executors.newSingleThreadExecutor();
    private final Shizuku.OnRequestPermissionResultListener permListener =
            (requestCode, grantResult) -> refreshUi();

    private TextView status;
    private TextView log;
    private ScrollView scroll;
    private Button reqBtn;
    private Button runBtn;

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
        runBtn.setText("开始提权 + insmod");

        scroll = new ScrollView(this);
        scroll.setBackgroundColor(0xFF111111);

        log = new TextView(this);
        log.setTextColor(0xFF00FF66);
        log.setTextSize(11);
        log.setTypeface(Typeface.MONOSPACE);
        log.setTextIsSelectable(true);
        log.setPadding(gap, gap, gap, gap);
        log.setText("[console] 就绪\n");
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
            s = "Shizuku 已授权，可以开始";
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

    private void verifyShell() {
        if (!isReady()) return;
        exec.execute(() -> {
            try {
                append("[verify] 通过 Shizuku 执行: id; getenforce; boot_id");
                sh(new String[]{"sh", "-c", "id; getenforce; cat /proc/sys/kernel/random/boot_id"}, null);
                append("[verify] done");
            } catch (Throwable t) {
                append("[verify] ERROR: " + Log.getStackTraceString(t));
            }
        });
    }

    private void chain() {
        try {
            append("[app] === 1/4 推送 timer 到 " + TMP + " ===");
            byte[] timer = asset("timer_pd2339");
            append("[app] timer bytes=" + timer.length);
            sh(new String[]{"sh", "-c",
                    "cat > /data/local/tmp/timer_pd2339 && chmod 755 /data/local/tmp/timer_pd2339 && echo pushed"},
                    timer);

            append("[app] === 2/4 推送 ko（按当前 boot_id 命名） ===");
            byte[] ko = asset("kernelsu-fresh-device.ko");
            append("[app] ko bytes=" + ko.length);
            sh(new String[]{"sh", "-c",
                    "B=$(cut -c1-8 /proc/sys/kernel/random/boot_id); "
                            + "D=/data/local/tmp/kernelsu-fresh-device-$B.ko; "
                            + "cat > $D && chmod 644 $D && echo \"ko=$D boot=$B\""},
                    ko);

            append("[app] === 3/4 A 轮：shell tp_off ===");
            sh(new String[]{"sh", "-c",
                    "cd /data/local/tmp && ./timer_pd2339 shell tp_off"},
                    "id\ngetenforce\ncat /proc/sys/kernel/random/boot_id\nexit\n"
                            .getBytes(StandardCharsets.UTF_8));

            append("[app] === 4/4 B 轮：fake tp_off（insmod） ===");
            sh(new String[]{"sh", "-c",
                    "cd /data/local/tmp && ./timer_pd2339 fake tp_off"},
                    new byte[0]);

            append("[app] chain finished");
        } catch (Throwable t) {
            append("[app] ERROR: " + Log.getStackTraceString(t));
        } finally {
            ui.post(() -> runBtn.setEnabled(true));
        }
    }

    private byte[] asset(String name) throws Exception {
        try (InputStream in = getAssets().open(name)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return out.toByteArray();
        }
    }

    private void sh(String[] cmd, byte[] stdin) throws Exception {
        IShizukuService svc = IShizukuService.Stub.asInterface(Shizuku.getBinder());
        if (svc == null) throw new IllegalStateException("Shizuku binder not available");
        IRemoteProcess rp = svc.newProcess(cmd, null, TMP);
        ParcelFileDescriptor outPfd = rp.getOutputStream();
        ParcelFileDescriptor inPfd = rp.getInputStream();
        ParcelFileDescriptor errPfd = rp.getErrorStream();

        Thread out = new Thread(() -> pump(new ParcelFileDescriptor.AutoCloseInputStream(inPfd)));
        Thread err = new Thread(() -> pump(new ParcelFileDescriptor.AutoCloseInputStream(errPfd)));
        out.start();
        err.start();

        try (OutputStream os = new ParcelFileDescriptor.AutoCloseOutputStream(outPfd)) {
            if (stdin != null && stdin.length > 0) {
                os.write(stdin);
                os.flush();
            }
        }

        out.join();
        err.join();
        int rc = rp.waitFor();
        append("[app] exit=" + rc);
    }

    private void pump(InputStream in) {
        if (in == null) return;
        try {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                String s = new String(buf, 0, n, StandardCharsets.UTF_8);
                ui.post(() -> {
                    log.append(s);
                    scroll.post(() -> scroll.fullScroll(View.FOCUS_DOWN));
                });
            }
        } catch (Throwable ignored) {
        }
    }
}
