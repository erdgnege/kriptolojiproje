package proje.ortak;

import java.io.IOException;
import java.nio.file.Path;

/** Çözülmüş dosya paketlerini birleştirir (Muhammet). */
public final class FileReceiver {
    private final Path targetDir;

    public FileReceiver(Path targetDir) {
        this.targetDir = targetDir;
    }

    public void start(byte[] payload) throws IOException {
        throw new UnsupportedOperationException("Muhammet yazacak");
    }

    public void chunk(byte[] payload) throws IOException {
        throw new UnsupportedOperationException("Muhammet yazacak");
    }

    /** Boyut ve SHA-256 tutmazsa IOException fırlatır. */
    public Path finish() throws IOException {
        throw new UnsupportedOperationException("Muhammet yazacak");
    }
}
