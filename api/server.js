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

const db = createClient(
  SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY
);

// TOKEN
function createToken(user) {
  return jwt.sign(
    { sub: user.id, role: user.role },
    JWT_SECRET,
    { expiresIn: "12h" }
  );
}

// AUTHENTICATION
function auth(req, res, next) {
  try {
    const token = (req.headers.authorization || "")
      .replace(/^Bearer /, "");

    const decoded = jwt.verify(token, JWT_SECRET);
    req.auth = decoded;
    next();
  } catch {
    res.status(401).json({
      error: "Please login again."
    });
  }
}

// ADMIN ACCESS
function adminOnly(req, res, next) {
  if (req.auth.role !== "admin") {
    return res.status(403).json({
      error: "Admin access required."
    });
  }

  next();
}

// ACTIVE PLAYER CHECK
async function activePlayer(req, res, next) {
  try {
    const { data: user, error } = await db
      .from("users")
      .select("id,role,active,coin_balance")
      .eq("id", req.auth.sub)
      .maybeSingle();

    if (
      error ||
      !user ||
      user.role !== "member" ||
      !user.active
    ) {
      return res.status(403).json({
        error: "Player account unavailable."
      });
    }

    req.player = user;
    next();

  } catch {
    res.status(500).json({
      error: "Could not verify player."
    });
  }
}

// HEALTH CHECK
app.get("/health", (req, res) => {
  res.json({
    ok: true,
    service: "YOUR LUCK API"
  });
});

// ONE-TIME ADMIN SETUP
app.post("/setup/bootstrap-admin", async (req, res) => {
  if (!ADMIN_BOOTSTRAP_ID || !ADMIN_BOOTSTRAP_PASSWORD) {
    return res.status(404).json({
      error: "Setup disabled."
    });
  }

  try {
    const { data: existing } = await db
      .from("users")
      .select("id")
      .eq("role", "admin")
      .limit(1);

    if (existing?.length) {
      return res.status(409).json({
        error: "Admin already exists."
      });
    }

    const passwordHash = await bcrypt.hash(
      ADMIN_BOOTSTRAP_PASSWORD,
      12
    );

    const { error } = await db.from("users").insert({
      user_id: ADMIN_BOOTSTRAP_ID,
      display_name: "Administrator",
      password_hash: passwordHash,
      role: "admin",
      coin_balance: 0
    });

    if (error) throw error;

    res.json({
      success: true,
      message: "Admin created."
    });

  } catch {
    res.status(500).json({
      error: "Admin setup failed."
    });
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
      return res.status(400).json({
        error: "Enter ID and password."
      });
    }

    const { data: user, error } = await db
      .from("users")
      .select("*")
      .eq("user_id", userId.trim())
      .maybeSingle();

    if (error || !user || !user.active) {
      return res.status(401).json({
        error: "Invalid login details."
      });
    }

    const valid = await bcrypt.compare(
      password,
      user.password_hash
    );

    if (!valid) {
      return res.status(401).json({
        error: "Invalid login details."
      });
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
    res.status(500).json({
      error: "Login failed."
    });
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
    return res.status(401).json({
      error: "Account unavailable."
    });
  }

  res.json({ user });
});

// CHANGE ADMIN USER ID AND PASSWORD
app.post(
  "/admin/account/credentials",
  auth,
  adminOnly,
  async (req, res) => {
    try {
      const {
        currentPassword,
        newUserId,
        newPassword
      } = req.body || {};

      if (
        typeof currentPassword !== "string" ||
        typeof newUserId !== "string" ||
        typeof newPassword !== "string" ||
        !currentPassword ||
        !newUserId.trim() ||
        newPassword.length < 6 ||
        newPassword.length > 72
      ) {
        return res.status(400).json({
          error: "Enter your current password, a valid new ID, and a password of at least 6 characters."
        });
      }

      const cleanUserId = newUserId.trim();

      if (!/^[a-zA-Z0-9_.-]{3,30}$/.test(cleanUserId)) {
        return res.status(400).json({
          error: "User ID must be 3-30 characters and use only letters, numbers, dots, underscores or hyphens."
        });
      }

      const { data: admin, error: adminError } = await db
        .from("users")
        .select("id,user_id,password_hash,role,active")
        .eq("id", req.auth.sub)
        .maybeSingle();

      if (
        adminError ||
        !admin ||
        admin.role !== "admin" ||
        !admin.active
      ) {
        return res.status(403).json({
          error: "Admin account unavailable."
        });
      }

      const passwordValid = await bcrypt.compare(
        currentPassword,
        admin.password_hash
      );

      if (!passwordValid) {
        return res.status(401).json({
          error: "Current password is incorrect."
        });
      }

      if (cleanUserId !== admin.user_id) {
        const { data: existing, error: checkError } = await db
          .from("users")
          .select("id")
          .eq("user_id", cleanUserId)
          .maybeSingle();

        if (checkError) throw checkError;

        if (existing) {
          return res.status(409).json({
            error: "This User ID is already taken."
          });
        }
      }

      const passwordHash = await bcrypt.hash(
        newPassword,
        12
      );

      const { error: updateError } = await db
        .from("users")
        .update({
          user_id: cleanUserId,
          password_hash: passwordHash
        })
        .eq("id", admin.id);

      if (updateError) throw updateError;

      res.json({
        success: true,
        message: "Admin credentials updated successfully. Please login again."
      });

    } catch (error) {
      console.error("Admin credentials update failed:", error);

      res.status(500).json({
        error: "Could not update admin credentials."
      });
    }
  }
);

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
      password.length < 12
    ) {
      return res.status(400).json({
        error: "Password must be at least 12 characters."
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
      .select("id,user_id,display_name,role,coin_balance")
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
    return res.status(500).json({
      error: "Could not load users."
    });
  }

  res.json({ users: data });
});

// ADMIN VIRTUAL COIN MANAGEMENT
app.post("/admin/coins", auth, adminOnly, async (req, res) => {
  try {
    const {
      playerId,
      amount,
      action,
      note = ""
    } = req.body || {};

    if (
      typeof playerId !== "string" ||
      !/^[0-9a-f-]{36}$/i.test(playerId) ||
      !Number.isSafeInteger(amount) ||
      amount <= 0 ||
      !["add", "deduct"].includes(action) ||
      typeof note !== "string"
    ) {
      return res.status(400).json({
        error: "Invalid coin management details."
      });
    }

    const { data, error } = await db.rpc(
      "manage_player_coins",
      {
        p_user_id: playerId,
        p_amount: amount,
        p_type: action === "add"
          ? "admin_add"
          : "admin_deduct",
        p_note: note.slice(0, 200)
      }
    );

    if (error) throw error;

    res.json({
      success: true,
      message: "Coins updated successfully.",
      newBalance: data
    });

  } catch {
    res.status(400).json({
      error: "Could not update coins."
    });
  }
});

// FREE SLOT GAME
app.post("/games/slot/play", auth, async (req, res) => {
  try {
    const { level } = req.body || {};

    if (![10, 50, 100, 500].includes(level)) {
      return res.status(400).json({
        error: "Select a valid game level."
      });
    }

    const { data: user, error } = await db
      .from("users")
      .select("id,role,active,coin_balance")
      .eq("id", req.auth.sub)
      .maybeSingle();

    if (
      error ||
      !user ||
      user.role !== "member" ||
      !user.active
    ) {
      return res.status(403).json({
        error: "Player account unavailable."
      });
    }

    res.json({
      success: true,
      message: "Free game round started.",
      selectedLevel: level,
      balance: user.coin_balance
    });

  } catch {
    res.status(500).json({
      error: "Could not start game."
    });
  }
});

// SHARED ROULETTE CURRENT ROUND
app.get(
  "/games/roulette/round",
  auth,
  activePlayer,
  async (req, res) => {
    try {
      const { data, error } = await db.rpc(
        "get_or_create_roulette_round"
      );

      const round = Array.isArray(data) ? data[0] : data;

      if (error || !round || !round.started_at || !round.ends_at) {
        console.error("Roulette round error:", error);

        return res.status(500).json({
          error: "Could not load Roulette round."
        });
      }

      const now = Date.now();
      const startedAt = new Date(round.started_at).getTime();

      const elapsed = Math.max(
        0,
        (now - startedAt) / 1000
      );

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

      let phaseEndsAt;

      if (phase === "selection") {
        phaseEndsAt = startedAt + 24000;
      } else if (phase === "spinning") {
        phaseEndsAt = startedAt + 30000;
      } else {
        phaseEndsAt = new Date(round.ends_at).getTime();
      }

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
  }
);

// SHARED ROULETTE HISTORY
app.get(
  "/games/roulette/history",
  auth,
  activePlayer,
  async (req, res) => {
    try {
      const { data, error } = await db
        .from("roulette_rounds")
        .select("round_number,winning_number,started_at,ends_at")
        .lte("ends_at", new Date().toISOString())
        .order("round_number", {
          ascending: false
        })
        .limit(8);

      if (error) throw error;

      res.json({
        success: true,
        history: data || []
      });

    } catch (error) {
      console.error("Roulette history error:", error);

      res.status(500).json({
        error: "Could not load Roulette history."
      });
    }
  }
);

// START SERVER
app.listen(process.env.PORT || 3000, "0.0.0.0", () => {
  console.log("YOUR LUCK API is running.");
});
