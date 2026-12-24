// ADMIN: ROYAL CARD WHEEL BETTING HISTORY ONLY
// GET /admin/card-bets?limit=200
// GET /admin/card-bets?playerId=<users.id>

app.get("/admin/card-bets", auth, adminOnly, async (req, res) => {
  try {
    const playerId = typeof req.query.playerId === "string"
      ? req.query.playerId
      : null;

    const requestedLimit = Number.parseInt(req.query.limit, 10);
    const limit = Number.isInteger(requestedLimit)
      ? Math.min(Math.max(requestedLimit, 1), 1000)
      : 200;

    if (playerId && !validId(playerId)) {
      return res.status(400).json({ error: "Invalid player ID." });
    }

    const allBets = [];
    const pageSize = 1000;
    let offset = 0;

    // Load all matching Royal Card Wheel bets.
    while (true) {
      let query = db
        .from("card_wheel_bets")
        .select("user_id,round_number,selection,amount,pay,paid,won,created_at")
        .order("created_at", { ascending: false })
        .range(offset, offset + pageSize - 1);

      if (playerId) {
        query = query.eq("user_id", playerId);
      }

      const { data, error } = await query;

      if (error) throw error;

      const page = data || [];
      allBets.push(...page);

      if (page.length < pageSize) break;
      offset += pageSize;
    }

    // Load player names and IDs.
    const playerIds = [...new Set(allBets.map(bet => bet.user_id))];
    const playerMap = new Map();

    for (let i = 0; i < playerIds.length; i += 500) {
      const batch = playerIds.slice(i, i + 500);

      const { data: players, error } = await db
        .from("users")
        .select("id,user_id,display_name")
        .in("id", batch);

      if (error) throw error;

      for (const player of players || []) {
        playerMap.set(player.id, player);
      }
    }

    const bets = allBets.slice(0, limit).map(bet => {
      const player = playerMap.get(bet.user_id);
      const paid = bet.paid === true;
      const payout = Number(bet.won || 0);
      const amount = Number(bet.amount || 0);

      const result = !paid
        ? "Pending"
        : payout > 0
          ? "Win"
          : "Loss";

      return {
        playerId: player?.user_id || bet.user_id,
        playerName: player?.display_name || "Unknown player",
        roundNumber: bet.round_number,
        selection: bet.selection,
        amount,
        result,
        payout,
        net: paid ? payout - amount : null,
        createdAt: bet.created_at
      };
    });

    const totalBets = allBets.length;

    const totalPointsBet = allBets.reduce(
      (sum, bet) => sum + Number(bet.amount || 0),
      0
    );

    const totalPointsWon = allBets.reduce(
      (sum, bet) => sum + (
        bet.paid ? Number(bet.won || 0) : 0
      ),
      0
    );

    const totalPointsLost = allBets.reduce(
      (sum, bet) => sum + (
        bet.paid && Number(bet.won || 0) <= 0
          ? Number(bet.amount || 0)
          : 0
      ),
      0
    );

    const pendingBets = allBets.filter(
      bet => bet.paid !== true
    ).length;

    const settledNet = allBets.reduce(
      (sum, bet) => sum + (
        bet.paid
          ? Number(bet.won || 0) - Number(bet.amount || 0)
          : 0
      ),
      0
    );

    res.json({
      summary: {
        totalBets,
        totalPointsBet,
        totalPointsWon,
        totalPointsLost,
        pendingBets,
        netPoints: settledNet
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