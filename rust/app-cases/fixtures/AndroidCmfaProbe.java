import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.concurrent.atomic.AtomicInteger;

import org.mahoro.android.Mahoro;

/** Android app_process test with a caller-provided TUN inside a private namespace. */
public final class AndroidCmfaProbe extends Mahoro.VpnHost {
    private final AtomicInteger sockets = new AtomicInteger();
    private final AtomicInteger owners = new AtomicInteger();
    private final AtomicInteger denied = new AtomicInteger();
    private final File deny;

    private AndroidCmfaProbe(String home) {
        // protect(int) operates on this socket only. The fixture never establishes a VPN.
        super(new VpnService());
        deny = new File(home, "deny");
    }

    private static void require(boolean success, String description) {
        if (!success) {
            throw new AssertionError(description);
        }
    }

    @Override
    public boolean protect(int fd) {
        if (deny.exists()) {
            denied.incrementAndGet();
            throw new IllegalStateException("expected exception in protect");
        }
        boolean success = super.protect(fd);
        if (success) {
            sockets.incrementAndGet();
        }
        return success;
    }

    @Override
    public int connectionOwnerUid(int protocol, String source, int sourcePort,
                                  String destination, int destinationPort) {
        require(protocol == OsConstants.IPPROTO_TCP || protocol == OsConstants.IPPROTO_UDP,
                "unexpected protocol");
        require(sourcePort > 0 && destinationPort == 18080, "unexpected endpoints");
        require(("10.237.91.1".equals(source) && "198.18.0.2".equals(destination))
                || ("fd00:27f::1".equals(source) && "fd00:27e::2".equals(destination)),
                "unexpected IP addresses");
        owners.incrementAndGet();
        return 12345;
    }

    @Override
    public String packageName(int uid) {
        require(uid == 12345, "unexpected UID");
        return "org.mahoro.fixture";
    }

    public static void main(String[] args) throws Exception {
        System.load(args[0]);
        String home = args[1];
        byte[] config = Files.readAllBytes(Paths.get(args[2]));
        AndroidCmfaProbe host = new AndroidCmfaProbe(home);
        ParcelFileDescriptor original = ParcelFileDescriptor.adoptFd(3);
        try (ParcelFileDescriptor backup = ParcelFileDescriptor.dup(original.getFileDescriptor())) {
            require(Mahoro.start(home, config, 3, null) == -OsConstants.EINVAL, "missing callback");
            require(Mahoro.start(home, config, -1, host) == -OsConstants.EBADF, "invalid fd");
            require(Mahoro.start(home, config, original.getFd(), host) == 0, "start");
            require(Mahoro.start(home, config, 3, host) == -OsConstants.EBUSY, "duplicate start");
            original.close();
            File stop = new File(home, "stop");
            for (int i = 0; !stop.exists(); i++) {
                require(i < 2000, "shutdown timeout");
                Thread.sleep(10);
            }
            require(Mahoro.stop() == 0 && Mahoro.stop() == 0, "stop");
            require(host.sockets.get() >= 8, "VpnService.protect");
            require(host.owners.get() >= 8, "connection owner");
            require(host.denied.get() > 0, "expected a rejected socket");
            require(Mahoro.start(home, config, backup.getFd(), host) == 0, "restart");
            require(Mahoro.stop() == 0, "second stop");
            require(backup.getFileDescriptor().valid(), "caller lost descriptor");
        }
        System.out.println("embedded callbacks and restart passed");
    }
}
