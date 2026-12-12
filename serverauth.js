package dev.serverauth;

import org.bukkit.Bukkit;
import org.bukkit.ChatColor;
import org.bukkit.Location;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.entity.EntityPickupItemEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.AsyncPlayerChatEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerDropItemEvent;
import org.bukkit.event.player.PlayerInteractEntityEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.scoreboard.DisplaySlot;
import org.bukkit.scoreboard.Objective;
import org.bukkit.scoreboard.Scoreboard;
import net.md_5.bungee.api.ChatMessageType;
import net.md_5.bungee.api.chat.TextComponent;
import java.text.SimpleDateFormat;
import java.util.Date;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.File;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * ServerAuth - register/login system.
 * Works for Java and Eaglercraft players (Eaglercraft joins through EaglercraftXServer
 * as a normal Player, so everything here applies to both).
 */
public final class ServerAuth extends JavaPlugin implements Listener, CommandExecutor {

    private static final Pattern NAME_PATTERN = Pattern.compile("^[A-Za-z0-9_]{3,16}$");
    private static final List<String> ALLOWED_PRE_LOGIN_COMMANDS =
            List.of("/login", "/l", "/register", "/reg");
    private static final SecureRandom RNG = new SecureRandom();
    private static final int PBKDF2_ITERATIONS = 120_000;

    private final Set<UUID> authed = ConcurrentHashMap.newKeySet();
    private final Map<UUID, Integer> attempts = new ConcurrentHashMap<>();
    private final Map<UUID, Long> joinTime = new ConcurrentHashMap<>();
    private final Map<UUID, Location> savedLocations = new ConcurrentHashMap<>();
    private final Object fileLock = new Object();

    private File accountsFile;
    private YamlConfiguration accounts;

    // ------------------------------------------------------------------ lifecycle

    @Override
    public void onEnable() {
        saveDefaultConfig();
        loadAccounts();

        getServer().getPluginManager().registerEvents(this, this);
        for (String c : List.of("register", "login", "changepassword", "nauth")) {
            getCommand(c).setExecutor(this);
        }

        // Once per second: action bar countdown, chat reminders, and timeout kicks
        Bukkit.getScheduler().runTaskTimer(this, this::tickUnauthed, 20L, 20L);

        getLogger().info("ServerAuth enabled.");
    }

    // ------------------------------------------------------------------ storage

    private void loadAccounts() {
        accountsFile = new File(getDataFolder(), "accounts.yml");
        getDataFolder().mkdirs();
        accounts = YamlConfiguration.loadConfiguration(accountsFile);
    }

    private void saveAccounts() {
        synchronized (fileLock) {
            try {
                accounts.save(accountsFile);
            } catch (IOException e) {
                getLogger().severe("Could not save accounts.yml: " + e.getMessage());
            }
        }
    }

    private static String key(Player p) {
        return p.getName().toLowerCase();
    }

    private boolean isRegistered(Player p) {
        synchronized (fileLock) {
            return accounts.contains(key(p) + ".hash");
        }
    }

    private boolean isAuthed(Player p) {
        return authed.contains(p.getUniqueId());
    }

    // ------------------------------------------------------------------ hashing

    private static byte[] hash(String password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, 256);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
    }

    private static String b64(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    private static byte[] unb64(String s) {
        return Base64.getDecoder().decode(s);
    }

    // ------------------------------------------------------------------ messaging

    private String color(String s) {
        return ChatColor.translateAlternateColorCodes('&', s);
    }

    private String raw(String path) {
        return getConfig().getString("messages." + path, path);
    }

    private void send(Player p, String path) {
        p.sendMessage(color(raw("prefix") + raw(path)));
    }

    private void send(Player p, String path, Map<String, String> vars) {
        String m = raw(path);
        for (Map.Entry<String, String> e : vars.entrySet()) {
            m = m.replace("%" + e.getKey() + "%", e.getValue());
        }
        p.sendMessage(color(raw("prefix") + m));
    }

    private void kick(Player p, String path) {
        Bukkit.getScheduler().runTask(this, () -> {
            if (p.isOnline()) p.kickPlayer(color(raw(path)));
        });
    }

    // ------------------------------------------------------------------ commands

    @Override
    public boolean onCommand(CommandSender sender, Command cmd, String label, String[] args) {
        String name = cmd.getName().toLowerCase();

        if (name.equals("nauth")) {
            return handleAdmin(sender, args);
        }
        if (!(sender instanceof Player p)) {
            sender.sendMessage("Players only.");
            return true;
        }

        switch (name) {
            case "register" -> handleRegister(p, args);
            case "login" -> handleLogin(p, args);
            case "changepassword" -> handleChangePassword(p, args);
        }
        return true;
    }

    private void handleRegister(Player p, String[] args) {
        if (isAuthed(p)) { send(p, "already-authed"); return; }
        if (isRegistered(p)) { send(p, "already-registered"); return; }
        if (args.length != 2) { send(p, "usage-register"); return; }
        if (!NAME_PATTERN.matcher(p.getName()).matches()) { send(p, "bad-username"); return; }
        if (!args[0].equals(args[1])) { send(p, "password-mismatch"); return; }

        int min = getConfig().getInt("min-password-length", 6);
        if (args[0].length() < min) {
            send(p, "password-short", Map.of("min", String.valueOf(min)));
            return;
        }

        String password = args[0];
        // Hash off the main thread so the server doesn't lag
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            try {
                byte[] salt = new byte[16];
                RNG.nextBytes(salt);
                byte[] h = hash(password, salt);

                synchronized (fileLock) {
                    if (accounts.contains(key(p) + ".hash")) return; // double-submit guard
                    accounts.set(key(p) + ".salt", b64(salt));
                    accounts.set(key(p) + ".hash", b64(h));
                    accounts.set(key(p) + ".registered", System.currentTimeMillis());
                    saveAccounts();
                }
                Bukkit.getScheduler().runTask(this, () -> {
                    if (!p.isOnline()) return;
                    onAuthenticated(p, "registered");
                });
            } catch (Exception e) {
                getLogger().severe("Register error: " + e);
                Bukkit.getScheduler().runTask(this, () -> send(p, "error"));
            }
        });
    }

    private void handleLogin(Player p, String[] args) {
        if (isAuthed(p)) { send(p, "already-authed"); return; }
        if (!isRegistered(p)) { send(p, "not-registered"); return; }
        if (args.length != 1) { send(p, "usage-login"); return; }

        String password = args[0];
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            try {
                String saltB64, hashB64;
                synchronized (fileLock) {
                    saltB64 = accounts.getString(key(p) + ".salt");
                    hashB64 = accounts.getString(key(p) + ".hash");
                }
                boolean ok = MessageDigest.isEqual(hash(password, unb64(saltB64)), unb64(hashB64));

                Bukkit.getScheduler().runTask(this, () -> {
                    if (!p.isOnline()) return;
                    if (ok) {
                        synchronized (fileLock) {
                            accounts.set(key(p) + ".lastLogin", System.currentTimeMillis());
                        }
                        onAuthenticated(p, "logged-in");
                    } else {
                        int max = getConfig().getInt("max-login-attempts", 5);
                        int used = attempts.merge(p.getUniqueId(), 1, Integer::sum);
                        if (used >= max) {
                            kick(p, "too-many-attempts");
                        } else {
                            send(p, "password-wrong", Map.of("left", String.valueOf(max - used)));
                        }
                    }
                });
            } catch (Exception e) {
                getLogger().severe("Login error: " + e);
                Bukkit.getScheduler().runTask(this, () -> send(p, "error"));
            }
        });
    }

    private void handleChangePassword(Player p, String[] args) {
        if (!isAuthed(p)) { send(p, "must-login"); return; }
        if (args.length != 2) { send(p, "usage-changepw"); return; }

        int min = getConfig().getInt("min-password-length", 6);
        if (args[1].length() < min) {
            send(p, "password-short", Map.of("min", String.valueOf(min)));
            return;
        }

        String oldPw = args[0], newPw = args[1];
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            try {
                String saltB64, hashB64;
                synchronized (fileLock) {
                    saltB64 = accounts.getString(key(p) + ".salt");
                    hashB64 = accounts.getString(key(p) + ".hash");
                }
                boolean ok = MessageDigest.isEqual(hash(oldPw, unb64(saltB64)), unb64(hashB64));
                if (!ok) {
                    Bukkit.getScheduler().runTask(this, () ->
                            send(p, "password-wrong", Map.of("left", "-")));
                    return;
                }
                byte[] salt = new byte[16];
                RNG.nextBytes(salt);
                byte[] h = hash(newPw, salt);
                synchronized (fileLock) {
                    accounts.set(key(p) + ".salt", b64(salt));
                    accounts.set(key(p) + ".hash", b64(h));
                    saveAccounts();
                }
                Bukkit.getScheduler().runTask(this, () -> send(p, "changed-password"));
            } catch (Exception e) {
                getLogger().severe("Change password error: " + e);
                Bukkit.getScheduler().runTask(this, () -> send(p, "error"));
            }
        });
    }

    private boolean handleAdmin(CommandSender sender, String[] args) {
        if (args.length >= 1 && args[0].equalsIgnoreCase("reload")) {
            reloadConfig();
            sender.sendMessage(ChatColor.GREEN + "ServerAuth config reloaded.");
            return true;
        }
        if (args.length == 2 && args[0].equalsIgnoreCase("unregister")) {
            String target = args[1].toLowerCase();
            synchronized (fileLock) {
                if (!accounts.contains(target + ".hash")) {
                    sender.sendMessage(ChatColor.RED + "No account for " + args[1]);
                    return true;
                }
                accounts.set(target, null);
                saveAccounts();
            }
            Player online = Bukkit.getPlayerExact(args[1]);
            if (online != null) {
                authed.remove(online.getUniqueId());
                send(online, "remind-register");
            }
            sender.sendMessage(ChatColor.GREEN + "Removed account " + args[1] + ". They can /register again.");
            return true;
        }
        if (args.length == 1 && args[0].equalsIgnoreCase("setloginspawn")) {
            if (!(sender instanceof Player admin)) {
                sender.sendMessage("Players only.");
                return true;
            }
            getConfig().set("login-spawn", admin.getLocation());
            saveConfig();
            sender.sendMessage(ChatColor.GREEN + "Login spawn set to your current location.");
            return true;
        }
        sender.sendMessage(ChatColor.YELLOW + "/nauth unregister <player> | setloginspawn | reload");
        return true;
    }

    // ------------------------------------------------------------------ join / quit

    @EventHandler
    public void onJoin(PlayerJoinEvent e) {
        Player p = e.getPlayer();
        UUID id = p.getUniqueId();
        authed.remove(id);
        attempts.remove(id);
        joinTime.put(id, System.currentTimeMillis());

        // Move them to the waiting spot (if one is set); we remember where they were
        Location spawn = getConfig().getLocation("login-spawn");
        if (spawn != null && spawn.getWorld() != null) {
            savedLocations.put(id, p.getLocation());
            p.teleport(spawn);
        }

        boolean registered = isRegistered(p);

        // Big title that stays on screen until they log in
        int timeout = getConfig().getInt("timeout-seconds", 90);
        p.sendTitle(
                color(raw(registered ? "title-login" : "title-register")),
                color(raw(registered ? "subtitle-login" : "subtitle-register")),
                10, timeout * 20, 10);

        send(p, registered ? "join-login" : "join-register");
        showLoginScoreboard(p, registered);
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent e) {
        Player p = e.getPlayer();
        UUID id = p.getUniqueId();

        // If they leave while still waiting, put them back so the server saves their real position
        Location back = savedLocations.remove(id);
        if (back != null && !isAuthed(p)) {
            p.teleport(back);
        }
        authed.remove(id);
        attempts.remove(id);
        joinTime.remove(id);
    }

    // ------------------------------------------------------------------ login screen helpers

    /** Called on the main thread once a player registers or logs in successfully. */
    private void onAuthenticated(Player p, String messageKey) {
        UUID id = p.getUniqueId();
        authed.add(id);
        attempts.remove(id);
        joinTime.remove(id);

        p.resetTitle();
        p.spigot().sendMessage(ChatMessageType.ACTION_BAR, new TextComponent(""));
        p.setScoreboard(Bukkit.getScoreboardManager().getMainScoreboard());

        Location back = savedLocations.remove(id);
        if (back != null) {
            p.teleport(back);
        }
        send(p, messageKey);
    }

    /** Runs every second: action bar countdown, periodic chat reminder, timeout kick. */
    private void tickUnauthed() {
        int timeout = getConfig().getInt("timeout-seconds", 90);
        int remind = Math.max(1, getConfig().getInt("remind-every-seconds", 15));
        long now = System.currentTimeMillis();

        for (Player p : Bukkit.getOnlinePlayers()) {
            if (isAuthed(p)) continue;
            Long start = joinTime.get(p.getUniqueId());
            if (start == null) continue;

            int elapsed = (int) ((now - start) / 1000);
            int left = timeout - elapsed;
            if (left <= 0) {
                p.kickPlayer(color(raw("timeout-kick")));
                continue;
            }

            boolean registered = isRegistered(p);
            String bar = raw(registered ? "actionbar-login" : "actionbar-register")
                    .replace("%seconds%", String.valueOf(left));
            p.spigot().sendMessage(ChatMessageType.ACTION_BAR, new TextComponent(color(bar)));

            if (elapsed > 0 && elapsed % remind == 0) {
                send(p, registered ? "remind-login" : "remind-register");
            }
        }
    }

    /** Sidebar shown until login, e.g. "Waiting for you to log in / Useful commands". */
    private void showLoginScoreboard(Player p, boolean registered) {
        if (!getConfig().getBoolean("scoreboard.enabled", true)) return;

        List<String> lines = getConfig().getStringList(
                registered ? "scoreboard.login-lines" : "scoreboard.register-lines");
        String date = new SimpleDateFormat("MM/dd/yy").format(new Date());

        Scoreboard board = Bukkit.getScoreboardManager().getNewScoreboard();
        Objective obj = board.registerNewObjective("serverauth", "dummy",
                color(getConfig().getString("scoreboard.title", "&c&lMY SERVER")));
        obj.setDisplaySlot(DisplaySlot.SIDEBAR);

        for (int i = 0; i < lines.size(); i++) {
            // Every sidebar entry must be unique, so pad with invisible reset codes
            String entry = color(lines.get(i).replace("%date%", date))
                    + ChatColor.RESET.toString().repeat(i + 1);
            obj.getScore(entry).setScore(lines.size() - i);
        }
        p.setScoreboard(board);
    }

    // ------------------------------------------------------------------ restrictions
    // Everything below blocks actions until the player is logged in.

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onMove(PlayerMoveEvent e) {
        if (isAuthed(e.getPlayer()) || e.getTo() == null) return;
        Location from = e.getFrom(), to = e.getTo();
        if (from.getX() != to.getX() || from.getY() != to.getY() || from.getZ() != to.getZ()) {
            Location back = from.clone();
            back.setYaw(to.getYaw());
            back.setPitch(to.getPitch());
            e.setTo(back);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onChat(AsyncPlayerChatEvent e) {
        if (!isAuthed(e.getPlayer())) {
            e.setCancelled(true);
            send(e.getPlayer(), "must-login");
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onCommand(PlayerCommandPreprocessEvent e) {
        if (isAuthed(e.getPlayer())) return;
        String first = e.getMessage().toLowerCase().split(" ")[0];
        if (!ALLOWED_PRE_LOGIN_COMMANDS.contains(first)) {
            e.setCancelled(true);
            send(e.getPlayer(), "must-login");
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onInteract(PlayerInteractEvent e) {
        if (!isAuthed(e.getPlayer())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onInteractEntity(PlayerInteractEntityEvent e) {
        if (!isAuthed(e.getPlayer())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onBreak(BlockBreakEvent e) {
        if (!isAuthed(e.getPlayer())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onPlace(BlockPlaceEvent e) {
        if (!isAuthed(e.getPlayer())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onDrop(PlayerDropItemEvent e) {
        if (!isAuthed(e.getPlayer())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onPickup(EntityPickupItemEvent e) {
        if (e.getEntity() instanceof Player p && !isAuthed(p)) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onInvClick(InventoryClickEvent e) {
        if (e.getWhoClicked() instanceof Player p && !isAuthed(p)) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onInvOpen(InventoryOpenEvent e) {
        if (e.getPlayer() instanceof Player p && !isAuthed(p)) e.setCancelled(true);
    }

    /** Unlogged players can't take damage (so nobody can be griefed while typing a password)... */
    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onDamage(EntityDamageEvent e) {
        if (e.getEntity() instanceof Player p && !isAuthed(p)) e.setCancelled(true);
    }

    /** ...and can't hurt anyone else either. */
    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onDamageOthers(EntityDamageByEntityEvent e) {
        if (e.getDamager() instanceof Player p && !isAuthed(p)) e.setCancelled(true);
    }
}
