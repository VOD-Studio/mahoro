package org.mahoro.android;

import android.net.ConnectivityManager;
import android.net.InetAddresses;
import android.net.VpnService;
import android.os.Build;

import java.net.InetSocketAddress;
import java.util.Objects;

/** Android host interface for libmahoro_cli.so. Load the library before calling start. */
public final class Mahoro {
    private Mahoro() {}

    /** Called on native workers. Return promptly and leave socket ownership with Mahoro. */
    public interface Host {
        boolean protect(int fd);
        int connectionOwnerUid(int protocol, String source, int sourcePort,
                               String destination, int destinationPort);
        String packageName(int uid);
    }

    /** Default callbacks for an active VPN service. Override for custom app attribution. */
    public static class VpnHost implements Host {
        private final VpnService service;

        public VpnHost(VpnService service) {
            this.service = Objects.requireNonNull(service);
        }

        @Override
        public boolean protect(int fd) {
            return service.protect(fd);
        }

        @Override
        public int connectionOwnerUid(int protocol, String source, int sourcePort,
                                      String destination, int destinationPort) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                return -1;
            }
            ConnectivityManager connectivity = service.getSystemService(ConnectivityManager.class);
            if (connectivity == null) {
                return -1;
            }
            try {
                return connectivity.getConnectionOwnerUid(
                        protocol,
                        new InetSocketAddress(InetAddresses.parseNumericAddress(source), sourcePort),
                        new InetSocketAddress(InetAddresses.parseNumericAddress(destination),
                                              destinationPort));
            } catch (IllegalArgumentException | SecurityException unavailable) {
                return -1;
            }
        }

        @Override
        public String packageName(int uid) {
            String[] packages = service.getPackageManager().getPackagesForUid(uid);
            return packages == null || packages.length == 0 ? "" : packages[0];
        }
    }

    /**
     * Start one service using a caller-owned VPN descriptor. The caller may close it after
     * return. Call on a background thread. Returns zero on success or a negative errno.
     */
    public static native int start(String home, byte[] config, int tunFd, Host host);

    /** Stop the service and release all callback references. Call on a background thread. */
    public static native int stop();

    /**
     * Replace the process-wide system DNS list with numeric socket addresses such as
     * "192.0.2.1:53" and "[2001:db8::1]:53". An empty array clears the list.
     * Returns zero on success or a negative errno with the previous list unchanged.
     */
    public static native int updateSystemDNS(String[] servers);

    /** Drop cached answers and pooled DNS connections. Returns zero or a negative errno. */
    public static native int flushDNS();
}
