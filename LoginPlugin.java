package it.login;

import io.papermc.paper.event.player.AsyncChatEvent;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.title.Title;
import org.bukkit.entity.Player;
import org.bukkit.event.*;
import org.bukkit.event.block.*;
import org.bukkit.event.entity.*;
import org.bukkit.event.inventory.*;
import org.bukkit.event.player.*;
import org.bukkit.plugin.java.JavaPlugin;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.*;

public final class LoginPlugin extends JavaPlugin implements Listener {
    private static final int SECONDI = 60, TENTATIVI = 3;

    private static final class Attesa {
        int secondi = SECONDI, errori;
        boolean verifica; // controllo password in corso
    }

    private final Map<UUID, Attesa> attesa = new HashMap<>();

    @Override
    public void onEnable() {
        getServer().getPluginManager().registerEvents(this, this);
        getServer().getOnlinePlayers().forEach(this::blocca);
        getServer().getScheduler().runTaskTimer(this, this::ricorda, 20, 20);
    }

    private String chiave(Player p) {
        return "utenti." + p.getName().toLowerCase(Locale.ROOT);
    }

    private void blocca(Player p) {
        attesa.put(p.getUniqueId(), new Attesa());
        p.closeInventory();
    }

    private boolean bloccato(Object chi) {
        return chi instanceof Player p && attesa.containsKey(p.getUniqueId());
    }

    private void ricorda() {
        for (Player p : getServer().getOnlinePlayers()) {
            Attesa a = attesa.get(p.getUniqueId());
            if (a == null) continue;
            if (--a.secondi <= 0) {
                p.kick(Component.text("Tempo scaduto, rientra e riprova."));
                continue;
            }
            String comando = getConfig().contains(chiave(p)) ? "/login <password>" : "/register <password> <password>";
            p.showTitle(Title.title(Component.text("Accedi", NamedTextColor.AQUA),
                    Component.text(comando + "  (" + a.secondi + "s)", NamedTextColor.WHITE),
                    Title.Times.times(Duration.ZERO, Duration.ofMillis(1500), Duration.ZERO)));
        }
    }

    @EventHandler
    public void onPreLogin(AsyncPlayerPreLoginEvent e) {
        // impedisce di buttare fuori chi è già dentro usando lo stesso nome
        if (getServer().getPlayerExact(e.getName()) != null) {
            e.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, Component.text("Sei già connesso."));
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onEntrata(PlayerJoinEvent e) {
        blocca(e.getPlayer());
    }

    @EventHandler
    public void onUscita(PlayerQuitEvent e) {
        attesa.remove(e.getPlayer().getUniqueId());
    }

    // I comandi si leggono qui e si annullano: così la password non finisce nel log
    @EventHandler(priority = EventPriority.LOWEST)
    public void onComando(PlayerCommandPreprocessEvent e) {
        String[] parti = e.getMessage().substring(1).split(" ");
        String nome = parti.length > 0 ? parti[0].toLowerCase(Locale.ROOT) : "";
        if (nome.startsWith("login:")) nome = nome.substring(6);
        boolean accesso = nome.equals("login") || nome.equals("register");
        Player p = e.getPlayer();
        Attesa a = attesa.get(p.getUniqueId());
        if (a == null && !accesso) return;
        e.setCancelled(true);
        if (a == null) {
            p.sendMessage("Hai già effettuato l'accesso.");
            return;
        }
        if (!accesso || a.verifica) return;

        String salvata = getConfig().getString(chiave(p));
        if (nome.equals("register")) {
            if (salvata != null) p.sendMessage("Sei già registrato: usa /login.");
            else if (parti.length != 3 || !parti[1].equals(parti[2])) p.sendMessage("Scrivi: /register password password");
            else if (parti[1].length() < 6) p.sendMessage("Usa almeno 6 caratteri.");
            else calcola(p, a, parti[1], null);
        } else {
            if (salvata == null) p.sendMessage("Prima registrati con /register.");
            else if (parti.length != 2) p.sendMessage("Scrivi: /login password");
            else calcola(p, a, parti[1], salvata);
        }
    }

    private void calcola(Player p, Attesa a, String password, String salvata) {
        a.verifica = true;
        getServer().getScheduler().runTaskAsynchronously(this, () -> {
            byte[] sale = new byte[16];
            if (salvata == null) new SecureRandom().nextBytes(sale);
            else sale = Base64.getDecoder().decode(salvata.split(":")[0]);
            byte[] hash = hash(password, sale);
            boolean giusta = salvata == null
                    || MessageDigest.isEqual(hash, Base64.getDecoder().decode(salvata.split(":")[1]));
            String nuova = Base64.getEncoder().encodeToString(sale) + ":" + Base64.getEncoder().encodeToString(hash);
            getServer().getScheduler().runTask(this, () -> {
                a.verifica = false;
                if (!p.isOnline() || attesa.get(p.getUniqueId()) != a) return;
                if (!giusta) {
                    if (++a.errori >= TENTATIVI) p.kick(Component.text("Troppi tentativi errati."));
                    else p.sendMessage("Password sbagliata.");
                    return;
                }
                if (salvata == null) {
                    getConfig().set(chiave(p), nuova);
                    saveConfig();
                }
                attesa.remove(p.getUniqueId());
                p.clearTitle();
                p.sendMessage(Component.text("Accesso effettuato, buon divertimento!", NamedTextColor.GREEN));
            });
        });
    }

    private static byte[] hash(String password, byte[] sale) {
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(new PBEKeySpec(password.toCharArray(), sale, 210_000, 256)).getEncoded();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException(ex);
        }
    }

    // Finché non ha fatto l'accesso, il giocatore non può fare nulla (ma può guardarsi intorno)
    @EventHandler public void a(PlayerMoveEvent e) { if (bloccato(e.getPlayer()) && e.hasChangedPosition()) e.setCancelled(true); }
    @EventHandler public void a(AsyncChatEvent e) { if (bloccato(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void a(PlayerInteractEvent e) { if (bloccato(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void a(PlayerInteractEntityEvent e) { if (bloccato(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void a(BlockBreakEvent e) { if (bloccato(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void a(BlockPlaceEvent e) { if (bloccato(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void a(PlayerDropItemEvent e) { if (bloccato(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void a(PlayerSwapHandItemsEvent e) { if (bloccato(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void a(EntityPickupItemEvent e) { if (bloccato(e.getEntity())) e.setCancelled(true); }
    @EventHandler public void a(InventoryOpenEvent e) { if (bloccato(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void a(InventoryClickEvent e) { if (bloccato(e.getWhoClicked())) e.setCancelled(true); }
    @EventHandler public void a(EntityDamageEvent e) { if (bloccato(e.getEntity())) e.setCancelled(true); }
    @EventHandler public void a(EntityDamageByEntityEvent e) { if (bloccato(e.getDamager())) e.setCancelled(true); }
}
