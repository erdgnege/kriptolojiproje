package proje.sunucu;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;

/** TCP portunu dinler ve her yeni bağlantı için ayrı bir thread açar (Ege). */
public class SocketServer implements AutoCloseable {
    private final ServerSocket serverSocket;
    private final MessageRouter router = new MessageRouter();

    /** port = 0 verilirse işletim sistemi boş bir port seçer (testlerde kullanılır). */
    public SocketServer(int port) throws IOException {
        this.serverSocket = new ServerSocket(port);
    }

    public int getPort() {
        return serverSocket.getLocalPort();
    }

    /** Sunucu kapanana kadar bağlantı kabul eder. */
    public void serve() {
        Log.info("Sunucu " + getPort() + " portunda dinliyor");
        while (!serverSocket.isClosed()) {
            try {
                Socket socket = serverSocket.accept();
                ClientSession session = new ClientSession(socket, router);
                Thread t = new Thread(session::run, "oturum-" + socket.getRemoteSocketAddress());
                t.setDaemon(true);
                t.start();
            } catch (IOException e) {
                if (!serverSocket.isClosed()) {
                    Log.info("Bağlantı kabul edilemedi: " + e.getMessage());
                }
            }
        }
        Log.info("Sunucu kapandı");
    }

    @Override
    public void close() throws IOException {
        serverSocket.close();
    }
}
