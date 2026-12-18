package proje.ortak;

/** Ağda giden tek bir paket: tipi, mesaj numarası ve verisi. */
public record Packet(PacketType type, int messageId, byte[] payload) {}
