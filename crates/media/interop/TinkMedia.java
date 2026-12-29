// Google Tink's own Java library on the files of zeyt-media (services/media/ARCHITECTURE.md §5): the reference that the
// Rust code is checked against. Not shipped; run by interop/run.sh.
//
//   vectors <dir>                        writes Tink's encryption of the test contents into <dir>
//   decrypt <key hex> <in> <out>         opens a file the Rust code wrote
import com.google.crypto.tink.subtle.AesGcmHkdfStreaming;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public final class TinkMedia {
  static final byte[] ASSOCIATED_DATA = "zeyt-media-v1".getBytes(StandardCharsets.US_ASCII);
  // The sizes the vectors cover: empty, one byte, segment 0 exactly and one past, two segments exactly and one past.
  static final int[] SIZES = {0, 1, 65480, 65481, 131000, 131001};

  static AesGcmHkdfStreaming aead(byte[] key) throws Exception {
    return new AesGcmHkdfStreaming(key, "HmacSha256", 32, 65536, 0);
  }

  // The vectors' key and contents, the same in tests/tink.rs.
  static byte[] vectorKey() {
    byte[] key = new byte[32];
    for (int i = 0; i < key.length; i++) key[i] = (byte) i;
    return key;
  }

  static byte[] content(int size) {
    byte[] content = new byte[size];
    for (int i = 0; i < size; i++) content[i] = (byte) ((i * 31 + 7) % 256);
    return content;
  }

  static byte[] hex(String text) {
    byte[] bytes = new byte[text.length() / 2];
    for (int i = 0; i < bytes.length; i++) bytes[i] = (byte) Integer.parseInt(text.substring(2 * i, 2 * i + 2), 16);
    return bytes;
  }

  public static void main(String[] args) throws Exception {
    switch (args[0]) {
      case "vectors" -> {
        Path dir = Path.of(args[1]);
        Files.createDirectories(dir);
        for (int size : SIZES) {
          try (OutputStream out = aead(vectorKey()).newEncryptingStream(Files.newOutputStream(dir.resolve(size + ".bin")), ASSOCIATED_DATA)) {
            out.write(content(size));
          }
        }
      }
      case "decrypt" -> {
        try (InputStream in = aead(hex(args[1])).newDecryptingStream(Files.newInputStream(Path.of(args[2])), ASSOCIATED_DATA)) {
          Files.write(Path.of(args[3]), in.readAllBytes());
        }
      }
      default -> throw new IllegalArgumentException(args[0]);
    }
  }
}
