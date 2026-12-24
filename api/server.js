const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { createClient } = require("@supabase/supabase-js");

const app = express();

app.use(helmet());
app.use(cors());
app.use(express.json({ limit: "20kb" }));

const {
  SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY,
  JWT_SECRET,
  ADMIN_BOOTSTRAP_ID,
  ADMIN_BOOTSTRAP_PASSWORD
} = process.env;

if (
  !SUPABASE_URL ||
  !SUPABASE_SERVICE_ROLE_KEY ||
  !JWT_SECRET ||
  JWT_SECRET.length < 32
) {
  throw new Error("Missing required environment variables.");
}

const db = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY);

function createToken(user) {
  return jwt.sign(
    { sub: user.id, role: user.role },
    JWT_SECRET,
    { expiresIn: "12h" }
  );
}

function auth(req, res, next) {
  try {
    const token = (req.headers.authorization || "").replace(/^Bearer /, "");
    req.auth = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Please login again." });
  }
}

function adminOnly(req, res, next) {
  if (req.auth.role !== "admin") {
    return res.status(403).json({ error: "Admin access required." });
  }
  next();
}

async function activePlayer(req, res, next) {
  try {
    const { data: user, error } = await db
      .from("users")
      .select("id,role,active,coin_balance")
      .eq("id", req.auth.sub)
      .maybeSingle();

    if (error || !user || user.role !== "member" || !user.active) {
      return res.status(403).json({ error: "Player account unavailable." });
    }

    req.player = user;
    next();
  } catch {
    res.status(500).json({ error: "Could not verify player." });
  }
}

function validId(id) {
  return typeof id === "string" && /^[0-9a-f-]{36}$/i.test(id);
}

// HEALTH
app.get("/health", (req, res) => {
  res.json({ ok: true, service: "YOUR LUCK API" });
});

// ONE-TIME ADMIN SETUP
app.post("/setup/bootstrap-admin", async (req, res) => {
  if (!ADMIN_BOOTSTRAP_ID || !ADMIN_BOOTSTRAP_PASSWORD) {
    return res.status(404).json({ error: "Setup disabled." });
  }

  try {
    const { data: existing } = await db
      .from("users")
      .select("id")
      .eq("role", "admin")
      .limit(1);

    if (existing?.length) {
      return res.status(409).json({ error: "Admin already exists." });
    }

    const passwordHash = await bcrypt.hash(ADMIN_BOOTSTRAP_PASSWORD, 12);

    const { error } = await db.from("users").insert({
      user_id: ADMIN_BOOTSTRAP_ID,
      display_name: "Administrator",
      password_hash: passwordHash,
      role: "admin",
      coin_balance: 0
    });

    if (error) throw error;

    res.json({ success: true, message: "Admin created." });
  } catch {
    res.status(500).json({ error: "Admin setup failed." });
  }
});

// LOGIN
app.post("/auth/login", async (req, res) => {
  try {
    const { userId, password } = req.body || {};

    if (
      typeof userId !== "string" ||
      typeof password !== "string" ||
      !userId.trim() ||
      !password
    ) {
      return res.status(400).json({ error: "Enter ID and password." });
    }

    const { data: user, error } = await db
      .from("users")
      .select("*")
      .eq("user_id", userId.trim())
      .maybeSingle();

    if (error || !user || !user.active) {
      return res.status(401).json({ error: "Invalid login details." });
    }

    const valid = await bcrypt.compare(password, user.password_hash);

    if (!valid) {
      return res.status(401).json({ error: "Invalid login details." });
    }

    res.json({
      token: createToken(user),
      user: {
        id: user.id,
        userId: user.user_id,
        displayName: user.display_name,
        role: user.role,
        coinBalance: user.coin_balance
      }
    });
  } catch {
    res.status(500).json({ error: "Login failed." });
  }
});

// CURRENT ACCOUNT
app.get("/me", auth, async (req, res) => {
  const { data: user, error } = await db
    .from("users")
    .select("id,user_id,display_name,role,coin_balance,active")
    .eq("id", req.auth.sub)
    .maybeSingle();

  if (error || !user || !user.active) {
    return res.status(401).json({ error: "Account unavailable." });
  }

  res.json({ user });
});

// CHANGE ADMIN ID AND PASSWORD
app.post("/admin/account/credentials", auth, adminOnly, async (req, res) => {
  try {
    const { currentPassword, newUserId, newPassword } = req.body || {};

    if (
      typeof currentPassword !== "string" ||
      typeof newUserId !== "string" ||
      typeof newPassword !== "string" ||
      !currentPassword ||
      newPassword.length < 6 ||
      newPassword.length > 72
    ) {
      return res.status(400).json({
        error: "Enter valid credentials. Password must be at least 6 characters."
      });
    }

    const cleanUserId = newUserId.trim();

    if (!/^[a-zA-Z0-9_.-]{3,30}$/.test(cleanUserId)) {
      return res.status(400).json({ error: "Invalid Admin User ID." });
    }

    const { data: admin, error } = await db
      .from("users")
      .select("id,user_id,password_hash,role,active")
      .eq("id", req.auth.sub)
      .maybeSingle();

    if (error || !admin || admin.role !== "admin" || !admin.active) {
      return res.status(403).json({ error: "Admin account unavailable." });
    }

    const valid = await bcrypt.compare(currentPassword, admin.password_hash);

    if (!valid) {
      return res.status(401).json({ error: "Current password is incorrect." });
    }

    if (cleanUserId !== admin.user_id) {
      const { data: existing, error: checkError } = await db
        .from("users")
        .select("id")
        .eq("user_id", cleanUserId)
        .maybeSingle();

      if (checkError) throw checkError;

      if (existing) {
        return res.status(409).json({ error: "This User ID is already taken." });
      }
    }

    const passwordHash = await bcrypt.hash(newPassword, 12);

    const { error: updateError } = await db
      .from("users")
      .update({ user_id: cleanUserId, password_hash: passwordHash })
      .eq("id", admin.id);

    if (updateError) throw updateError;

    res.json({
      success: true,
      message: "Admin credentials updated. Please login again."
    });
  } catch (error) {
    console.error("Admin credentials error:", error);
    res.status(500).json({ error: "Could not update admin credentials." });
  }
});

// CREATE PLAYER
app.post("/admin/users", auth, adminOnly, async (req, res) => {
  try {
    const { userId, displayName, password } = req.body || {};

    if (
      typeof userId !== "string" ||
      typeof displayName !== "string" ||
      typeof password !== "string" ||
      !userId.trim() ||
      !displayName.trim() ||
      password.length < 6 ||
      password.length > 12
    ) {
      return res.status(400).json({
        error: "Player password must be 6 to 12 characters."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const { data: user, error } = await db
      .from("users")
      .insert({
        user_id: userId.trim(),
        display_name: displayName.trim(),
        password_hash: passwordHash,
        role: "member",
        coin_balance: 0
      })
      .select("id,user_id,display_name,role,coin_balance,active")
      .single();

    if (error) throw error;

    res.status(201).json({ user });
  } catch {
    res.status(400).json({
      error: "Could not create account. Check User ID."
    });
  }
});

// LIST PLAYERS
app.get("/admin/users", auth, adminOnly, async (req, res) => {
  const { data, error } = await db
    .from("users")
    .select("id,user_id,display_name,role,coin_balance,active,created_at")
    .eq("role", "member")
    .order("created_at", { ascending: false });

  if (error) {
    return res.status(500).json({ error: "Could not load users." });
  }

  res.json({ users: data || [] });
});

// RESET PLAYER PASSWORD
app.post("/admin/users/:id/reset-password", auth, adminOnly, async (req, res) => {
  try {
    const playerId = req.params.id;
    const { newPassword } = req.body || {};

    if (
      !validId(playerId) ||
      typeof newPassword !== "string" ||
      newPassword.length < 6 ||
      newPassword.length > 72
    ) {
      return res.status(400).json({
        error: "Enter a valid password of at least 6 characters."
      });
    }

    const { data: player, error: findError } = await db
      .from("users")
      .select("id,role")
      .eq("id", playerId)
      .maybeSingle();

    if (findError) throw findError;

    if (!player || player.role !== "member") {
      return res.status(404).json({ error: "Player not found." });
    }

    const passwordHash = await bcrypt.hash(newPassword, 12);

    const { error } = await db
      .from("users")
      .update({ password_hash: passwordHash })
      .eq("id", playerId)
      .eq("role", "member");

    if (error) throw error;

    res.json({
      success: true,
      message: "Player password reset successfully."
    });
  } catch (error) {
    console.error("Password reset error:", error);
    res.status(500).json({ error: "Could not reset player password." });
  }
});

// DEACTIVATE OR RESTORE PLAYER
app.patch("/admin/users/:id/status", auth, adminOnly, async (req, res) => {
  try {
    const playerId = req.params.id;
    const { active } = req.body || {};

    if (!validId(playerId) || typeof active !== "boolean") {
      return res.status(400).json({ error: "Invalid account status." });
    }

    const { data: player, error: findError } = await db
      .from("users")
      .select("id,role")
      .eq("id", playerId)
      .maybeSingle();

    if (findError) throw findError;

    if (!player || player.role !== "member") {
      return res.status(404).json({ error: "Player not found." });
    }

    const { error } = await db
      .from("users")
      .update({ active })
      .eq("id", playerId)
      .eq("role", "member");

    if (error) throw error;

    res.json({
      success: true,
      message: active
        ? "Player account restored."
        : "Player account deactivated."
    });
  } catch (error) {
    console.error("Player status error:", error);
    res.status(500).json({ error: "Could not update player status." });
  }
});

// ADMIN VIRTUAL POINT MANAGEMENT
app.post("/admin/coins", auth, adminOnly, async (req, res) => {
  try {
    const { playerId, amount, action, note = "" } = req.body || {};

    if (
      !validId(playerId) ||
      !Number.isSafeInteger(amount) ||
      amount <= 0 ||
      !["add", "deduct"].includes(action) ||
      typeof note !== "string"
    ) {
      return res.status(400).json({
        error: "Invalid point management details."
      });
    }

    const { data, error } = await db.rpc("manage_player_coins", {
      p_user_id: playerId,
      p_amount: amount,
      p_type: action === "add" ? "admin_add" : "admin_deduct",
      p_note: note.slice(0, 200)
    });

    if (error) throw error;

    res.json({
      success: true,
      message: "Points updated successfully.",
      newBalance: data
    });
  } catch {
    res.status(400).json({ error: "Could not update points." });
  }
});

// FREE SLOT GAME
app.post("/games/slot/play", auth, activePlayer, async (req, res) => {
  const { level } = req.body || {};

  if (![10, 50, 100, 500].includes(level)) {
    return res.status(400).json({
      error: "Select a valid game level."
    });
  }

  res.json({
    success: true,
    message: "Free game round started.",
    selectedLevel: level,
    balance: req.player.coin_balance
  });
});

// ROULETTE ROUND
app.get("/games/roulette/round", auth, activePlayer, async (req, res) => {
  try {
    const { data, error } = await db.rpc("get_or_create_roulette_round");
    const round = Array.isArray(data) ? data[0] : data;

    if (error || !round || !round.started_at || !round.ends_at) {
      console.error("Roulette round error:", error);
      return res.status(500).json({
        error: "Could not load Roulette round."
      });
    }

    const now = Date.now();
    const startedAt = new Date(round.started_at).getTime();
    const elapsed = Math.max(0, (now - startedAt) / 1000);

    let phase;
    let winningNumber = null;
    let wheelNumber = null;

    if (elapsed < 24) {
      phase = "selection";
    } else if (elapsed < 30) {
      phase = "spinning";
      wheelNumber = round.winning_number;
    } else {
      phase = "result";
      winningNumber = round.winning_number;
      wheelNumber = round.winning_number;
    }

    const phaseEndsAt = phase === "selection"
      ? startedAt + 24000
      : phase === "spinning"
        ? startedAt + 30000
        : new Date(round.ends_at).getTime();

    res.json({
      success: true,
      roundNumber: round.round_number,
      phase,
      startedAt: round.started_at,
      remainingMilliseconds: Math.max(0, phaseEndsAt - now),
      winningNumber,
      wheelNumber,
      serverTime: new Date(now).toISOString()
    });
  } catch (error) {
    console.error("Roulette error:", error);
    res.status(500).json({
      error: "Could not load Roulette round."
    });
  }
});

// ROULETTE HISTORY
app.get("/games/roulette/history", auth, activePlayer, async (req, res) => {
  try {
    const { data, error } = await db
      .from("roulette_rounds")
      .select("round_number,winning_number,started_at,ends_at")
      .lte("ends_at", new Date().toISOString())
      .order("round_number", { ascending: false })
      .limit(8);

    if (error) throw error;

    res.json({ success: true, history: data || [] });
  } catch (error) {
    console.error("Roulette history error:", error);
    res.status(500).json({
      error: "Could not load Roulette history."
    });
  }
});

// ROYAL CARD WHEEL
const CARDS = [
  "K♥", "K♦", "K♣", "K♠",
  "Q♥", "Q♦", "Q♣", "Q♠",
  "J♥", "J♦", "J♣", "J♠"
];

const SELECTIONS = [...CARDS, "K", "Q", "J", "♥", "♦", "♣", "♠"];
const LOCK_MS = 8000;

app.get("/games/card-wheel/round", auth, activePlayer, async (req, res) => {
  try {
    const { data, error } = await db.rpc("get_or_create_card_wheel_round");
    const round = Array.isArray(data) ? data[0] : data;

    if (error || !round) throw error || new Error("No round");

    const remaining = Math.max(
      0,
      new Date(round.ends_at).getTime() - Date.now()
    );

    const reveal = remaining <= LOCK_MS;

    let multiplier = 1;

    if (reveal) {
      const extra = await db
        .from("card_wheel_rounds")
        .select("multiplier")
        .eq("round_number", round.round_number)
        .single();

      if (extra.error) throw extra.error;

      multiplier = extra.data.multiplier;
    }

    res.json({
      multiplier,
      roundNumber: round.round_number,
      winningCard: reveal ? CARDS[round.winning_card] : null,
      remainingMilliseconds: remaining
    });
  } catch (error) {
    console.error("Card wheel error:", error);
    res.status(500).json({
      error: "Unable to load card wheel round"
    });
  }
});

app.get("/games/card-wheel/history", auth, activePlayer, async (req, res) => {
  const { data, error } = await db
    .from("card_wheel_rounds")
    .select("round_number,winning_card,multiplier")
    .lte("ends_at", new Date(Date.now() + LOCK_MS).toISOString())
    .order("round_number", { ascending: false })
    .limit(10);

  if (error) {
    return res.status(500).json({
      error: "Unable to load history"
    });
  }

  res.json({
    history: (data || []).map(r => ({
      roundNumber: r.round_number,
      winningCard: CARDS[r.winning_card],
      multiplier: r.multiplier
    }))
  });
});

app.post("/games/card-wheel/bet", auth, activePlayer, async (req, res) => {
  const { roundNumber, selection, amount } = req.body || {};

  if (
    !Number.isSafeInteger(roundNumber) ||
    !SELECTIONS.includes(selection) ||
    ![10, 50, 100, 500].includes(amount)
  ) {
    return res.status(400).json({ error: "Invalid bet." });
  }

  const { error } = await db.rpc("place_card_bet", {
    p_user: req.player.id,
    p_round: roundNumber,
    p_selection: selection,
    p_amount: amount
  });

  if (error) {
    return res.status(400).json({ error: error.message });
  }

  res.json({ success: true });
});

app.post("/games/card-wheel/cancel", auth, activePlayer, async (req, res) => {
  const { roundNumber } = req.body || {};

  if (!Number.isSafeInteger(roundNumber)) {
    return res.status(400).json({ error: "Invalid round." });
  }

  const { error } = await db.rpc("cancel_card_bets", {
    p_user: req.player.id,
    p_round: roundNumber
  });

  if (error) {
    return res.status(400).json({ error: error.message });
  }

  res.json({ success: true });
});

// GLOBAL GAME SETTINGS
// Player probability is stored as a configuration value only.
// It does not control or change random game outcomes.

const SETTING_KEYS = [
  "card_pay",
  "rank_pay",
  "suit_pay",
  "bonus_chance",
  "min_bet",
  "max_bet",
  "player_win_probability"
];

const getSettings = () =>
  db.from("game_settings")
    .select(SETTING_KEYS.join(","))
    .eq("id", 1)
    .single();

// PLAYER SETTINGS
app.get("/games/card-wheel/settings", auth, activePlayer, async (req, res) => {
  try {
    const { data, error } = await getSettings();

    if (error || !data) {
      console.error("Player settings error:", error);
      return res.status(500).json({
        error: "Could not load settings."
      });
    }

    res.json(data);
  } catch (error) {
    console.error("Player settings error:", error);
    res.status(500).json({
      error: "Could not load settings."
    });
  }
});

// ADMIN SETTINGS AND STATISTICS
app.get("/admin/card-settings", auth, adminOnly, async (req, res) => {
  try {
    const [settings, stats] = await Promise.all([
      getSettings(),
      db.rpc("card_stats")
    ]);

    if (settings.error || stats.error) {
      console.error(
        "Admin settings read error:",
        settings.error || stats.error
      );

      return res.status(500).json({
        error: "Could not load settings."
      });
    }

    res.json({
      settings: settings.data,
      today: stats.data
    });
  } catch (error) {
    console.error("Admin settings read error:", error);
    res.status(500).json({
      error: "Could not load settings."
    });
  }
});

// ADMIN UPDATE SETTINGS
app.post("/admin/card-settings", auth, adminOnly, async (req, res) => {
  try {
    const update = {};

    for (const key of SETTING_KEYS) {
      const value = req.body?.[key];

      if (!Number.isSafeInteger(value) || value < 0) {
        return res.status(400).json({
          error: "Enter whole numbers only."
        });
      }

      update[key] = value;
    }

    if (
      update.player_win_probability < 0 ||
      update.player_win_probability > 100
    ) {
      return res.status(400).json({
        error: "Player Win Probability must be between 0 and 100."
      });
    }

    if (update.min_bet > update.max_bet) {
      return res.status(400).json({
        error: "Minimum bet cannot exceed maximum bet."
      });
    }

    const { data, error } = await db
      .from("game_settings")
      .update(update)
      .eq("id", 1)
      .select("id")
      .maybeSingle();

    if (error || !data) {
      console.error("Settings update error:", error);

      return res.status(400).json({
        error: "Could not update settings."
      });
    }

    res.json({
      success: true,
      message: "Global settings saved."
    });
  } catch (error) {
    console.error("Settings update error:", error);

    res.status(500).json({
      error: "Could not update settings."
    });
  }
});

// ADMIN: ROYAL CARD WHEEL BETTING HISTORY
app.get("/admin/card-bets", auth, adminOnly, async (req, res) => {
  try {
    const limit = Math.min(
      Math.max(parseInt(req.query.limit, 10) || 200, 1),
      1000
    );

    const playerId = req.query.playerId || null;

    if (playerId && !validId(playerId)) {
      return res.status(400).json({
        error: "Invalid player ID."
      });
    }

    let query = db
      .from("card_wheel_bets")
      .select("user_id,round_number,selection,amount,pay,paid,won,created_at")
      .order("created_at", { ascending: false })
      .limit(limit);

    if (playerId) {
      query = query.eq("user_id", playerId);
    }

    const { data: allBets, error } = await query;

    if (error) throw error;

    const playerIds = [
      ...new Set((allBets || []).map(bet => bet.user_id))
    ];

    const playerMap = new Map();

    if (playerIds.length > 0) {
      const { data: players, error: playerError } = await db
        .from("users")
        .select("id,user_id,display_name")
        .in("id", playerIds);

      if (playerError) throw playerError;

      for (const player of players || []) {
        playerMap.set(player.id, player);
      }
    }

    const bets = (allBets || []).map(bet => {
      const player = playerMap.get(bet.user_id);
      const amount = Number(bet.amount || 0);
      const payout = Number(bet.won || 0);
      const paid = bet.paid === true;

      return {
        playerId: player?.id || bet.user_id,
        playerName: player?.display_name || "Unknown player",
        roundNumber: bet.round_number,
        selection: bet.selection,
        amount,
        result: !paid
          ? "Pending"
          : payout > 0
            ? "Win"
            : "Loss",
        payout,
        net: paid ? payout - amount : null,
        createdAt: bet.created_at
      };
    });

    const totalPointsBet = (allBets || []).reduce(
      (sum, bet) => sum + Number(bet.amount || 0),
      0
    );

    const totalPointsWon = (allBets || []).reduce(
      (sum, bet) =>
        sum + (bet.paid ? Number(bet.won || 0) : 0),
      0
    );

    const totalPointsLost = (allBets || []).reduce(
      (sum, bet) =>
        sum + (
          bet.paid && Number(bet.won || 0) <= 0
            ? Number(bet.amount || 0)
            : 0
        ),
      0
    );

    const pendingBets = (allBets || []).filter(
      bet => bet.paid !== true
    ).length;

    res.json({
      summary: {
        totalBets: (allBets || []).length,
        totalPointsBet,
        totalPointsWon,
        totalPointsLost,
        pendingBets,
        netPoints: (allBets || []).reduce(
          (sum, bet) =>
            sum + (
              bet.paid
                ? Number(bet.won || 0) - Number(bet.amount || 0)
                : 0
            ),
          0
        )
      },
      bets
    });

  } catch (error) {
    console.error("Royal Card Wheel bet history error:", error);

    res.status(500).json({
      error: "Could not load Royal Card Wheel bet history."
    });
  }
});

// AUTOMATIC CARD BET SETTLEMENT
setInterval(async () => {
  const { error } = await db.rpc("settle_card_bets");

  if (error) {
    console.error("Settle error:", error.message);
  }
}, 1000);

// START SERVER
app.listen(process.env.PORT || 3000, "0.0.0.0", () => {
  console.log("YOUR LUCK API is running.");
});