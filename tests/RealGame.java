import java.awt.EventQueue;
import java.awt.Graphics;
import javax.swing.JFrame;
import javax.swing.JPanel;

/** Обычная программа на Java с окном и OpenGL: стоит на месте игры в тесте на ложные срабатывания. */
public final class RealGame {
    static volatile double sink;

    public static void main(String[] args) throws Exception {
        for (int t = 0; t < 4; t++) {
            Thread w = new Thread(() -> { for (long i = 0; ; i++) { sink += Math.sqrt(i); if (i % 5_000_000 == 0) Thread.yield(); if (i % 50_000_000 == 0) pause(); } });
            w.setDaemon(true);
            w.start();
        }
        EventQueue.invokeAndWait(() -> {
            JFrame f = new JFrame("LarpCheck test");
            f.setType(java.awt.Window.Type.UTILITY);
            f.add(new JPanel() { @Override protected void paintComponent(Graphics g) { super.paintComponent(g); g.fillOval(5, 5, 40, 40); repaint(100); } });
            f.setSize(160, 100);
            f.setFocusableWindowState(false);
            f.setVisible(true);
        });
        Thread.sleep(1500);
        System.out.println("ready");
        Thread.sleep(60_000);
        System.exit(0);
    }

    static void pause() { try { Thread.sleep(100); } catch (InterruptedException e) { Thread.currentThread().interrupt(); } }
}
