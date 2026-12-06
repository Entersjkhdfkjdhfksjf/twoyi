/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package io.twoyi.utils;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.res.AssetManager;
import android.os.Build;
import android.os.Process;
import android.os.SystemClock;
import android.util.DisplayMetrics;
import android.util.Log;

import com.hzy.libp7zip.P7ZipApi;
import com.topjohnwu.superuser.Shell;

import org.apache.commons.compress.archivers.sevenz.SevenZArchiveEntry;
import org.apache.commons.compress.archivers.sevenz.SevenZFile;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.Locale;
import java.util.Properties;
import java.util.TimeZone;

import io.twoyi.Renderer;

/**
 * @author weishu
 * @date 2021/10/22.
 */

public final class RomManager {

    private static final String TAG = "RomManager";

    private static final String ROOTFS_NAME = "rootfs.7z";

    private static final String ASSET_EROFS_GZ = "system.erofs.gz";

    private static final String ASSET_EROFS = "system.erofs";

    private static final String EXTERNAL_EROFS_GZ = "/storage/5829-1A0C/Virtualisation/system.erofs.gz";

    private static final String EXTERNAL_EROFS = "/storage/5829-1A0C/Virtualisation/system.erofs";

    private static final String ROM_INFO_FILE = "rom.ini";

    private static final String DEFAULT_INFO = "unknown";

    private static final String LOADER_FILE = "libloader.so";

    private static final String CUSTOM_ROM_FILE_NAME = "rootfs_3rd.7z";

    private RomManager() {
    }

    public static void initRootfs(Context context) {
        File propFile = getVendorPropFile(context);
        if (propFile.getParentFile() != null) {
            ensureDir(propFile.getParentFile());
        }
        String language = Locale.getDefault().getLanguage();
        String country = Locale.getDefault().getCountry();

        Properties properties = new Properties();

        properties.setProperty("persist.sys.language", language);
        properties.setProperty("persist.sys.country", country);

        TimeZone timeZone = TimeZone.getDefault();
        String timeZoneID = timeZone.getID();
        Log.i(TAG, "timezone: " + timeZoneID);
        properties.setProperty("persist.sys.timezone", timeZoneID);

        properties.setProperty("ro.sf.lcd_density", String.valueOf(DisplayMetrics.DENSITY_DEVICE_STABLE));

        try (Writer writer = new FileWriter(propFile)) {
            properties.store(writer, null);
        } catch (IOException ignored) {
        }
    }

    public static void ensureBootFiles(Context context) {

        // <rootdir>/dev/
        File rootfsDir = getRootfsDir(context);
        File devDir = new File(rootfsDir, "dev");
        ensureDir(new File(devDir, "input"));
        ensureDir(new File(devDir, "socket"));
        ensureDir(new File(devDir, "maps"));
        ensureDir(new File(devDir, "pts"));
        ensureDir(new File(devDir, "shm"));
        ensureDir(new File(devDir, "__properties__"));
        ensureDir(new File(devDir, "hwbinder"));
        ensureDir(new File(devDir, "vbinder"));
        ensureDir(new File(devDir, "selinux"));

        ensureDir(new File(rootfsDir, "data/system"));
        ensureDir(new File(rootfsDir, "data/local/tmp"));
        ensureDir(new File(rootfsDir, "data/misc"));
        ensureDir(new File(rootfsDir, "data/property"));

        // Clear stale property areas and unix sockets before cold boot.
        clearDirContents(new File(devDir, "__properties__"));
        clearDirContents(new File(devDir, "socket"));
        //noinspection ResultOfMethodCallIgnored
        new File(rootfsDir, "gfxstream-vulkan").delete();

        ensureDir(new File(context.getDataDir(), "socket"));

        createLoaderSymlink(context);

        killOrphanProcess();

        saveLastKmsg(context);
    }

    private static void createLoaderSymlink(Context context) {
        Path loaderSymlink = new File(context.getDataDir(), "loader64").toPath();
        String loaderPath = getLoaderPath(context);
        try {
            Files.deleteIfExists(loaderSymlink);
            Files.createSymbolicLink(loaderSymlink, Paths.get(loaderPath));
        } catch (IOException e) {
            throw new RuntimeException("symlink loader failed.", e);
        }
    }

    private static void killOrphanProcess() {
        Shell shell = ShellUtil.newSh();
        shell.newJob().add("ps -ef | awk '{if($3==1) print $2}' | xargs kill -9").exec();
    }

    private static void saveLastKmsg(Context context) {
        File lastKmsgFile = LogEvents.getLastKmsgFile(context);
        File kmsgFile = LogEvents.getKmsgFile(context);
        try {
            Files.move(kmsgFile.toPath(), lastKmsgFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException ignored) {
        }
    }

    public static class RomInfo {
        public String author = DEFAULT_INFO;
        public String version = DEFAULT_INFO;
        public String desc = DEFAULT_INFO;
        public String md5 = "";
        public long code = 0;

        @Override
        public String toString() {
            return "RomInfo{" +
                    "author='" + author + '\'' +
                    ", version='" + version + '\'' +
                    ", md5='" + md5 + '\'' +
                    ", code=" + code +
                    '}';
        }

        public boolean isValid() {
            return this != DEFAULT_ROM_INFO;
        }
    }

    public static final RomInfo DEFAULT_ROM_INFO = new RomInfo();

    public static boolean romExist(Context context) {
        File rootfs = getRootfsDir(context);
        return new File(rootfs, "init").exists()
                || new File(rootfs, "system/bin/init").exists();
    }

    public static boolean isAndroid13Rootfs(Context context) {
        File rootfs = getRootfsDir(context);
        return !new File(rootfs, "init").exists()
                && new File(rootfs, "system/bin/init").exists();
    }

    public static boolean needsUpgrade(Context context) {
        RomInfo currentRomInfo = getCurrentRomInfo(context);
        Log.i(TAG, "current rom: " + currentRomInfo);
        if (currentRomInfo.equals(DEFAULT_ROM_INFO)) {
            return true;
        }

        RomInfo romInfoFromAssets = getRomInfoFromAssets(context);
        Log.i(TAG, "asset rom: " + romInfoFromAssets);
        return romInfoFromAssets.code > currentRomInfo.code;
    }

    public static RomInfo getCurrentRomInfo(Context context) {
        File infoFile = new File(getRootfsDir(context), ROM_INFO_FILE);
        try (FileInputStream inputStream = new FileInputStream(infoFile)) {
            return getRomInfo(inputStream);
        } catch (Throwable e) {
            return DEFAULT_ROM_INFO;
        }
    }

    public static String getLoaderPath(Context context) {
        ApplicationInfo applicationInfo = context.getApplicationInfo();
        return new File(applicationInfo.nativeLibraryDir, LOADER_FILE).getAbsolutePath();
    }

    public static RomInfo getRomInfo(File rom) {
        if (isValidErofsImage(rom)) {
            RomInfo info = new RomInfo();
            info.author = "Android 13 (EROFS)";
            info.version = "13";
            info.code = 999999;
            info.desc = "Android 13 EROFS rootfs";
            info.md5 = "";
            return info;
        }
        try (SevenZFile zFile = new SevenZFile(rom)) {

            SevenZArchiveEntry entry;

            while ((entry = zFile.getNextEntry()) != null) {
                if (entry.getName().equals("rootfs/rom.ini")) {
                    byte[] content = new byte[(int) entry.getSize()];
                    zFile.read(content, 0, content.length);
                    ByteArrayInputStream bais = new ByteArrayInputStream(content);
                    return getRomInfo(bais);
                }
            }
        } catch (Throwable e) {
            LogEvents.trackError(e);
        }
        return DEFAULT_ROM_INFO;
    }

    private static boolean hasErofsMagicAt1024(InputStream in) throws IOException {
        byte[] buf = new byte[1028];
        int total = 0;
        while (total < buf.length) {
            int r = in.read(buf, total, buf.length - total);
            if (r <= 0) break;
            total += r;
        }
        return total >= 1028
                && (buf[1024] & 0xff) == 0xe2
                && (buf[1025] & 0xff) == 0xe1
                && (buf[1026] & 0xff) == 0xf5
                && (buf[1027] & 0xff) == 0xe0;
    }

    private static boolean isValidErofsImage(File file) {
        try (FileInputStream fis = new FileInputStream(file)) {
            byte[] head = new byte[2];
            if (fis.read(head) == 2 && (head[0] & 0xff) == 0x1f && (head[1] & 0xff) == 0x8b) {
                try (java.util.zip.GZIPInputStream gzis = new java.util.zip.GZIPInputStream(
                        new BufferedInputStream(new FileInputStream(file)))) {
                    return hasErofsMagicAt1024(gzis);
                }
            }
        } catch (IOException ignored) {
        }
        try (FileInputStream fis = new FileInputStream(file)) {
            return hasErofsMagicAt1024(fis);
        } catch (IOException ignored) {
        }
        return false;
    }

    public static RomInfo getRomInfoFromAssets(Context context) {
        AssetManager assets = context.getAssets();
        try (InputStream open = assets.open(ROM_INFO_FILE)) {
            return getRomInfo(open);
        } catch (Throwable ignored) {
        }
        return DEFAULT_ROM_INFO;
    }

    public static boolean extractRootfs(Context context, boolean romExist, boolean needsUpgrade, boolean forceInstall, boolean use3rdRom) {

        // force remove system dir to avoiding wired issues
        removeSystemPartition(context);
        removeVendorPartition(context);

        if (forceInstall || (!romExist && use3rdRom && get3rdRootfsFile(context).exists())) {
            if (use3rdRom) {
                // install 3rd rom
                boolean success = extract3rdRootfs(context);
                if (!success) {
                    showRootfsInstallationFailure(context);
                    return false;
                }
            } else {
                // factory reset!!
                if (!extractRootfsInAssets(context)) {
                    showRootfsInstallationFailure(context);
                    return false;
                }
            }

            // force install finish, reset the state.
            AppKV.setBooleanConfig(context, AppKV.FORCE_ROM_BE_RE_INSTALL, false);
            return true;
        }

        if (!romExist) {
            // first init
            return extractRootfsInAssets(context);
        }

        if (use3rdRom) {
            Log.w(TAG, "3rd ROM already extracted");
        } else if (needsUpgrade) {
            Log.i(TAG, "upgrade factory rom..");
            if (!extractRootfsInAssets(context)) {
                showRootfsInstallationFailure(context);
                return false;
            }
        }
        return true;
    }

    private static void showRootfsInstallationFailure(Context context) {
        // TODO
    }

    public static void reboot(Context context) {
        Intent intent = context.getPackageManager().getLaunchIntentForPackage(context.getPackageName());
        context.getApplicationContext().startActivity(intent);

        shutdown(context);
    }

    public static void shutdown(Context context) {
        System.exit(0);
        Process.killProcess(Process.myPid());
    }

    public static boolean extract3rdRootfs(Context context) {
        File rootfs3rd = get3rdRootfsFile(context);
        if (!rootfs3rd.exists()) {
            return false;
        }
        if (isErofsOrGzip(rootfs3rd)) {
            boolean ok = Renderer.extractErofs(rootfs3rd.getAbsolutePath(), getRootfsDir(context).getAbsolutePath());
            if (ok) writeDefaultRomInfoIfMissing(context);
            return ok;
        }
        int err = extractRootfs(context, rootfs3rd);
        return err == 0;
    }

    public static int extractRootfs(Context context, File rootfs7z) {

        int cpu = Runtime.getRuntime().availableProcessors();
        return P7ZipApi.executeCommand(String.format(Locale.US, "7z x -mmt=%d -aoa '%s' '-o%s'",
                cpu, rootfs7z, context.getDataDir()));
    }

    private static boolean copyAssetToFile(Context context, String assetName, File dst) {
        try (InputStream inputStream = new BufferedInputStream(context.getAssets().open(assetName));
             OutputStream os = new BufferedOutputStream(new FileOutputStream(dst))) {
            byte[] buffer = new byte[65536];
            int count;
            while ((count = inputStream.read(buffer)) > 0) {
                os.write(buffer, 0, count);
            }
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    public static boolean extractRootfsInAssets(Context context) {
        long t1 = SystemClock.elapsedRealtime();

        // 1. Prefer Android 13 EROFS image in assets if bundled.
        for (String erofsAsset : new String[]{ASSET_EROFS_GZ, ASSET_EROFS}) {
            File tmpImg = context.getFileStreamPath(erofsAsset);
            if (copyAssetToFile(context, erofsAsset, tmpImg)) {
                boolean ok = Renderer.extractErofs(tmpImg.getAbsolutePath(), getRootfsDir(context).getAbsolutePath());
                //noinspection ResultOfMethodCallIgnored
                tmpImg.delete();
                if (ok) writeDefaultRomInfoIfMissing(context);
                Log.i(TAG, "extract erofs asset " + erofsAsset + " ok=" + ok + " ms=" + (SystemClock.elapsedRealtime() - t1));
                return ok;
            }
        }

        // 2. Fallback to external workspace system.erofs(.gz) if present and readable.
        for (String extPath : new String[]{EXTERNAL_EROFS_GZ, EXTERNAL_EROFS}) {
            File extFile = new File(extPath);
            if (extFile.exists() && extFile.canRead()) {
                boolean ok = Renderer.extractErofs(extFile.getAbsolutePath(), getRootfsDir(context).getAbsolutePath());
                if (ok) writeDefaultRomInfoIfMissing(context);
                Log.i(TAG, "extract external erofs " + extPath + " ok=" + ok + " ms=" + (SystemClock.elapsedRealtime() - t1));
                return ok;
            }
        }

        // 3. Legacy 7z rootfs in assets.
        File rootfs7z = context.getFileStreamPath(ROOTFS_NAME);
        if (!copyAssetToFile(context, ROOTFS_NAME, rootfs7z)) {
            Log.e(TAG, "no rootfs asset or external erofs found");
            return false;
        }
        long t2 = SystemClock.elapsedRealtime();

        int ret = extractRootfs(context, rootfs7z);

        long t3 = SystemClock.elapsedRealtime();

        Log.i(TAG, "extract rootfs, read assets: " + (t2 - t1) + " un7z: " + (t3 - t2) + "ret: " + ret);

        return ret == 0;
    }

    private static boolean isErofsOrGzip(File file) {
        String name = file.getName().toLowerCase(Locale.US);
        if (name.endsWith(".erofs") || name.endsWith(".erofs.gz")) {
            return true;
        }
        try (FileInputStream fis = new FileInputStream(file)) {
            byte[] head = new byte[2];
            if (fis.read(head) == 2 && (head[0] & 0xff) == 0x1f && (head[1] & 0xff) == 0x8b) {
                return true;
            }
            if (fis.getChannel().size() > 1028) {
                fis.getChannel().position(1024);
                byte[] magic = new byte[4];
                if (fis.read(magic) == 4 &&
                        (magic[0] & 0xff) == 0xe2 && (magic[1] & 0xff) == 0xe1 &&
                        (magic[2] & 0xff) == 0xf5 && (magic[3] & 0xff) == 0xe0) {
                    return true;
                }
            }
        } catch (IOException ignored) {
        }
        return false;
    }

    private static void writeDefaultRomInfoIfMissing(Context context) {
        File infoFile = new File(getRootfsDir(context), ROM_INFO_FILE);
        if (infoFile.exists()) {
            return;
        }
        Properties prop = new Properties();
        prop.setProperty("author", "twoyi");
        prop.setProperty("version", "13");
        prop.setProperty("code", "999999");
        prop.setProperty("desc", "Android 13 EROFS");
        prop.setProperty("md5", "");
        try (Writer writer = new FileWriter(infoFile)) {
            prop.store(writer, null);
        } catch (IOException ignored) {
        }
    }

    private static void clearDirContents(File dir) {
        File[] children = dir.listFiles();
        if (children == null) {
            return;
        }
        for (File child : children) {
            if (child.isDirectory()) {
                IOUtils.deleteDirectory(child);
            } else {
                //noinspection ResultOfMethodCallIgnored
                child.delete();
            }
        }
    }

    public static File getRootfsDir(Context context) {
        return new File(context.getDataDir(), "rootfs");
    }

    public static File getRomSdcardDir(Context context) {
        return new File(getRootfsDir(context), "sdcard");
    }

    public static File getVendorDir(Context context) {
        return new File(getRootfsDir(context), "vendor");
    }

    public static File getVendorPropFile(Context context) {
        return new File(getVendorDir(context), "default.prop");
    }

    public static File get3rdRootfsFile(Context context) {
        return context.getFileStreamPath(CUSTOM_ROM_FILE_NAME);
    }

    public static boolean isAndroid12() {
        return Build.VERSION.PREVIEW_SDK_INT + Build.VERSION.SDK_INT == Build.VERSION_CODES.S;
    }

    private static void removePartition(Context context, String partition) {
        File rootfsDir = getRootfsDir(context);
        File systemDir = new File(rootfsDir, partition);

        IOUtils.deleteDirectory(systemDir);
    }

    private static void removeSystemPartition(Context context) {
        removePartition(context, "system");
    }

    private static void removeVendorPartition(Context context) {
        removePartition(context, "vendor");
    }

    private static RomInfo getRomInfo(InputStream in) {
        Properties prop = new Properties();
        try {
            prop.load(in);

            RomInfo info = new RomInfo();
            info.author = prop.getProperty("author");
            info.code = Long.parseLong(prop.getProperty("code"));
            info.version = prop.getProperty("version");
            info.desc = prop.getProperty("desc", DEFAULT_INFO);
            info.md5 = prop.getProperty("md5");
            return info;
        } catch (Throwable e) {
            Log.e(TAG, "read rom info err", e);
            return DEFAULT_ROM_INFO;
        }
    }

    private static void ensureDir(File file) {
        if (file.exists()) {
            return;
        }
        //noinspection ResultOfMethodCallIgnored
        file.mkdirs();
    }
}
