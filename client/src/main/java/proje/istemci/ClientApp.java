package proje.istemci;

import javax.swing.SwingUtilities;
import javax.swing.UIManager;

/** İstemci programının başlangıcı (Muhammet). */
public final class ClientApp {

    private ClientApp() {}

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (Exception ignored) {
                // varsayılan görünümle devam edilir
            }
            new ClientWindow().setVisible(true);
        });
    }
}