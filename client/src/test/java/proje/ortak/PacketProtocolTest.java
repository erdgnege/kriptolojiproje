package proje.ortak;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class PacketProtocolTest {

    private static byte[] yaz(Packet... paketler) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        for (Packet p : paketler) PacketProtocol.write(out, p);
        return bytes.toByteArray();
    }

    private static DataInputStream oku(byte[] bytes) {
        return new DataInputStream(new ByteArrayInputStream(bytes));
    }

    @Test
    void turkceMetinAynenOkunur() throws IOException {
        byte[] metin = "Merhaba, şifreli dünya! ğüşıöç".getBytes(StandardCharsets.UTF_8);
        Packet p = PacketProtocol.read(oku(yaz(new Packet(PacketType.TEXT, 7, metin))));
        assertEquals(PacketType.TEXT, p.type());
        assertEquals(7, p.messageId());
        assertArrayEquals(metin, p.payload());
    }

    @Test
    void baytDizilimiSozlesmeyeUyar() throws IOException {
        byte[] beklenen = {0, 0, 0, 2, 5, 0, 0, 0, 1, 'O', 'K'};
        assertArrayEquals(beklenen, yaz(new Packet(PacketType.TEXT, 1, new byte[] {'O', 'K'})));
    }

    @Test
    void bosVeriliPaketDokuzBayttir() throws IOException {
        byte[] bytes = yaz(new Packet(PacketType.READY, 0, new byte[0]));
        assertEquals(9, bytes.length);
        assertEquals(0, PacketProtocol.read(oku(bytes)).payload().length);
    }

    @Test
    void artArdaGelenPaketlerKarismaz() throws IOException {
        DataInputStream in = oku(yaz(
                new Packet(PacketType.TEXT, 1, new byte[] {1, 2, 3}),
                new Packet(PacketType.ACK, 1, new byte[0])));
        assertArrayEquals(new byte[] {1, 2, 3}, PacketProtocol.read(in).payload());
        assertEquals(PacketType.ACK, PacketProtocol.read(in).type());
    }

    @Test
    void gecersizUzunlukReddedilir() {
        byte[] cokBuyuk = {0x7f, 0, 0, 0, 5, 0, 0, 0, 1};
        byte[] negatif = {-1, -1, -1, -1, 5, 0, 0, 0, 1};
        assertThrows(IOException.class, () -> PacketProtocol.read(oku(cokBuyuk)));
        assertThrows(IOException.class, () -> PacketProtocol.read(oku(negatif)));
    }

    @Test
    void yarimKalanPaketHataVerir() throws IOException {
        byte[] tam = yaz(new Packet(PacketType.TEXT, 1, new byte[] {1, 2, 3}));
        byte[] yarim = java.util.Arrays.copyOf(tam, tam.length - 1);
        assertThrows(EOFException.class, () -> PacketProtocol.read(oku(yarim)));
    }

    @Test
    void bilinmeyenTipReddedilir() {
        assertThrows(IllegalArgumentException.class, () -> PacketType.of(99));
    }
}
