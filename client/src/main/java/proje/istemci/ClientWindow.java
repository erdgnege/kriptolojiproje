package proje.istemci;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import java.io.IOException;
import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import javax.swing.BorderFactory;
import javax.swing.ButtonGroup;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.WindowConstants;
import javax.swing.filechooser.FileNameExtensionFilter;
import proje.ortak.FileSender;
import proje.ortak.KeyExchangeMethod;
import proje.ortak.PacketProtocol;

/**
 * İstemci penceresi (Muhammet).
 *
 * ClientListener metotları ağ thread'inden çağrılır; ekran yalnızca
 * SwingUtilities.invokeLater ile güncellenir. Bağlanma ve gönderme
 * SwingWorker ile arka planda yapılır, böylece pencere donmaz.
 */
public class ClientWindow extends JFrame implements ClientListener {

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final JTextField hostField = new JTextField("127.0.0.1", 12);
    private final JSpinner portField = new JSpinner(new SpinnerNumberModel(PacketProtocol.PORT, 1, 65535, 1));
    private final JTextField nameField = new JTextField("A", 6);
    private final JRadioButton insecureButton = new JRadioButton("Güvensiz");
    private final JRadioButton secureButton = new JRadioButton("Güvenli", true);
    private final JComboBox<KeyExchangeMethod> methodBox = new JComboBox<>(KeyExchangeMethod.values());
    private final JButton connectButton = new JButton("Bağlan");

    private final JTextField messageField = new JTextField();
    private final JButton sendButton = new JButton("Gönder");
    private final JButton pdfButton = new JButton("PDF Seç");

    private final DefaultListModel<String> history = new DefaultListModel<>();
    private final JList<String> historyList = new JList<>(history);
    private final JLabel statusLabel = new JLabel("Bağlı değil");

    /** Gönderilen mesaj no -> geçmişteki satır; ACK gelince "iletildi" eklenir. */
    private final Map<Integer, Integer> sentRows = new HashMap<>();

    private ClientConnection connection;
    private boolean connected;

    public ClientWindow() {
        super("Güvenli Haberleşme İstemcisi");
        setDefaultCloseOperation(WindowConstants.EXIT_ON_CLOSE);
        buildLayout();
        wireEvents();
        updateControls();
        setMinimumSize(new Dimension(640, 480));
        pack();
        setLocationRelativeTo(null);
    }

    // ------------------------------------------------------------------
    // Yerleşim
    // ------------------------------------------------------------------

    private void buildLayout() {
        portField.setEditor(new JSpinner.NumberEditor(portField, "#"));
        JPanel settings = new JPanel(new GridBagLayout());
        settings.setBorder(BorderFactory.createTitledBorder("Bağlantı"));
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(3, 4, 3, 4);
        g.anchor = GridBagConstraints.WEST;

        g.gridy = 0;
        g.gridx = 0;
        settings.add(new JLabel("Sunucu IP:"), g);
        g.gridx = 1;
        settings.add(hostField, g);
        g.gridx = 2;
        settings.add(new JLabel("Port:"), g);
        g.gridx = 3;
        settings.add(portField, g);
        g.gridx = 4;
        settings.add(new JLabel("Ad:"), g);
        g.gridx = 5;
        settings.add(nameField, g);

        ButtonGroup modeGroup = new ButtonGroup();
        modeGroup.add(insecureButton);
        modeGroup.add(secureButton);
        g.gridy = 1;
        g.gridx = 0;
        settings.add(new JLabel("Mod:"), g);
        g.gridx = 1;
        JPanel modes = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        modes.add(insecureButton);
        modes.add(secureButton);
        settings.add(modes, g);
        g.gridx = 2;
        settings.add(new JLabel("Yöntem:"), g);
        g.gridx = 3;
        settings.add(methodBox, g);
        g.gridx = 5;
        settings.add(connectButton, g);

        historyList.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        JScrollPane historyScroll = new JScrollPane(historyList);
        historyScroll.setBorder(BorderFactory.createTitledBorder("Mesaj geçmişi"));

        JPanel sendPanel = new JPanel(new BorderLayout(4, 4));
        sendPanel.add(messageField, BorderLayout.CENTER);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        buttons.add(sendButton);
        buttons.add(pdfButton);
        sendPanel.add(buttons, BorderLayout.EAST);

        JPanel bottom = new JPanel(new BorderLayout(4, 4));
        bottom.setBorder(BorderFactory.createEmptyBorder(4, 6, 6, 6));
        bottom.add(sendPanel, BorderLayout.CENTER);
        bottom.add(statusLabel, BorderLayout.SOUTH);

        JPanel root = new JPanel(new BorderLayout(4, 4));
        root.add(settings, BorderLayout.NORTH);
        root.add(historyScroll, BorderLayout.CENTER);
        root.add(bottom, BorderLayout.SOUTH);
        setContentPane(root);
    }

    private void wireEvents() {
        insecureButton.addActionListener(e -> updateControls());
        secureButton.addActionListener(e -> updateControls());
        connectButton.addActionListener(e -> {
            if (connected) {
                disconnect();
            } else {
                connect();
            }
        });
        sendButton.addActionListener(e -> sendText());
        messageField.addActionListener(e -> sendText());
        pdfButton.addActionListener(e -> choosePdf());
        addWindowListener(new java.awt.event.WindowAdapter() {
            @Override
            public void windowClosing(java.awt.event.WindowEvent e) {
                closeConnectionQuietly();
            }
        });
    }

    /** Güvensiz modda yöntem listesi pasif; bağlıyken ayarlar kilitli. */
    private void updateControls() {
        boolean editable = !connected && connection == null;
        hostField.setEnabled(editable);
        portField.setEnabled(editable);
        nameField.setEnabled(editable);
        insecureButton.setEnabled(editable);
        secureButton.setEnabled(editable);
        methodBox.setEnabled(editable && secureButton.isSelected());
        connectButton.setText(connected ? "Bağlantıyı Kes" : "Bağlan");
        connectButton.setEnabled(connected || connection == null);
        messageField.setEnabled(connected);
        sendButton.setEnabled(connected);
        pdfButton.setEnabled(connected);
    }

    // ------------------------------------------------------------------
    // Kullanıcı işlemleri
    // ------------------------------------------------------------------

    private void connect() {
        String host = hostField.getText().trim();
        String name = nameField.getText().trim();
        if (host.isEmpty()) {
            showError("Sunucu IP adresini yazın.");
            return;
        }
        if (name.isEmpty() || name.contains("|")) {
            showError("İstemci adı boş olamaz ve \"|\" içeremez.");
            return;
        }
        int port = (Integer) portField.getValue();
        boolean secure = secureButton.isSelected();
        KeyExchangeMethod method = secure ? (KeyExchangeMethod) methodBox.getSelectedItem() : null;

        ClientConnection conn = new ClientConnection(host, port, name, secure, method, this);
        connection = conn;
        updateControls();
        setStatus("Bağlanılıyor: " + host + ":" + port + (secure ? " (" + method + ")" : " (güvensiz)"));

        new SwingWorker<Void, Void>() {
            @Override
            protected Void doInBackground() throws Exception {
                conn.connect();
                return null;
            }

            @Override
            protected void done() {
                try {
                    get();
                    connected = true;
                    setStatus("Bağlandı: " + name + (secure ? ", güvenli mod, " + method : ", güvensiz mod"));
                    addHistory("Sistem", "Sunucuya bağlanıldı");
                } catch (InterruptedException | ExecutionException ex) {
                    conn.close();
                    connection = null;
                    showError(connectError(cause(ex)));
                }
                updateControls();
            }
        }.execute();
    }

    private void disconnect() {
        closeConnectionQuietly();
        connected = false;
        connection = null;
        setStatus("Bağlantı kesildi");
        updateControls();
    }

    private void sendText() {
        String text = messageField.getText();
        if (!connected) {
            showError("Önce sunucuya bağlanın.");
            return;
        }
        if (text.isBlank()) {
            showError("Boş mesaj gönderilemez.");
            return;
        }
        ClientConnection conn = connection;
        messageField.setText("");
        new SwingWorker<Integer, Void>() {
            @Override
            protected Integer doInBackground() throws Exception {
                return conn.sendText(text);
            }

            @Override
            protected void done() {
                try {
                    int id = get();
                    int row = addHistory("Ben", text);
                    sentRows.put(id, row);
                } catch (InterruptedException | ExecutionException ex) {
                    messageField.setText(text);
                    showError("Mesaj gönderilemedi: " + message(cause(ex)));
                    markLostIfSocketError(cause(ex));
                }
            }
        }.execute();
    }

    private void choosePdf() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Gönderilecek PDF");
        chooser.setAcceptAllFileFilterUsed(false);
        chooser.setFileFilter(new FileNameExtensionFilter("PDF dosyaları (*.pdf)", "pdf"));
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        Path pdf = file.toPath();
        try {
            if (!Files.isRegularFile(pdf)) {
                showError("Dosya bulunamadı: " + file.getName());
                return;
            }
            if (!FileSender.isPdf(pdf)) {
                showError("Seçilen dosya PDF değil: " + file.getName());
                return;
            }
        } catch (IOException ex) {
            showError("Dosya okunamadı: " + file.getName());
            return;
        }
        ClientConnection conn = connection;
        setStatus("PDF gönderiliyor: " + file.getName());
        pdfButton.setEnabled(false);
        new SwingWorker<Integer, Void>() {
            @Override
            protected Integer doInBackground() throws Exception {
                return conn.sendPdf(pdf);
            }

            @Override
            protected void done() {
                pdfButton.setEnabled(connected);
                try {
                    int id = get();
                    int row = addHistory("Ben", "[PDF] " + file.getName());
                    sentRows.put(id, row);
                    setStatus("PDF gönderildi: " + file.getName());
                } catch (InterruptedException | ExecutionException ex) {
                    showError("PDF gönderilemedi: " + message(cause(ex)));
                    markLostIfSocketError(cause(ex));
                }
            }
        }.execute();
    }

    // ------------------------------------------------------------------
    // ClientListener: ağ thread'inden gelir, ekranı EDT üzerinde günceller
    // ------------------------------------------------------------------

    @Override
    public void onStatus(String message) {
        SwingUtilities.invokeLater(() -> setStatus(message));
    }

    @Override
    public void onText(String text) {
        SwingUtilities.invokeLater(() -> addHistory("Karşı", text));
    }

    @Override
    public void onFile(Path savedFile) {
        SwingUtilities.invokeLater(() -> {
            addHistory("Karşı", "[PDF] " + savedFile.getFileName() + " kaydedildi: " + savedFile.toAbsolutePath());
            setStatus("PDF alındı: " + savedFile.getFileName());
        });
    }

    @Override
    public void onAck(int messageId) {
        SwingUtilities.invokeLater(() -> {
            Integer row = sentRows.remove(messageId);
            if (row != null && row < history.size()) {
                history.set(row, history.get(row) + "  ✓ iletildi");
            }
        });
    }

    @Override
    public void onError(String message) {
        SwingUtilities.invokeLater(() -> {
            addHistory("Hata", message);
            setStatus(message);
        });
    }

    // ------------------------------------------------------------------
    // Yardımcılar
    // ------------------------------------------------------------------

    private int addHistory(String who, String text) {
        history.addElement("[" + LocalTime.now().format(TIME) + "] " + who + ": " + text);
        int row = history.size() - 1;
        historyList.ensureIndexIsVisible(row);
        return row;
    }

    private void setStatus(String message) {
        statusLabel.setText(message);
    }

    private void showError(String message) {
        setStatus(message);
        addHistory("Hata", message);
    }

    private void closeConnectionQuietly() {
        if (connection != null) {
            try {
                connection.close();
            } catch (RuntimeException ignored) {
                // pencere kapanırken hata gösterilmez
            }
        }
    }

    /** Soket hatasıysa bağlantı koptu sayılır; program kapanmaz, yeniden bağlanılabilir. */
    private void markLostIfSocketError(Throwable t) {
        if (t instanceof java.net.SocketException || t instanceof java.io.EOFException) {
            closeConnectionQuietly();
            connected = false;
            connection = null;
            showError("Bağlantı koptu. Yeniden bağlanabilirsiniz.");
            updateControls();
        }
    }

    private static Throwable cause(Throwable t) {
        return t instanceof ExecutionException && t.getCause() != null ? t.getCause() : t;
    }

    /** Sunucu kapalı veya IP yanlışsa kullanıcıya tek bir anlaşılır mesaj gösterilir. */
    private static String connectError(Throwable t) {
        if (t instanceof ConnectException || t instanceof UnknownHostException
                || t instanceof NoRouteToHostException || t instanceof SocketTimeoutException) {
            return "Sunucuya bağlanılamadı";
        }
        return "Sunucuya bağlanılamadı: " + message(t);
    }

    private static String message(Throwable t) {
        String m = t.getMessage();
        return m == null || m.isBlank() ? t.getClass().getSimpleName() : m;
    }
}