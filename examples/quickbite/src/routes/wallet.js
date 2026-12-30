import express from "express";
import { prisma } from "../lib/db.js";
import Mixpanel from "mixpanel";

const mp = Mixpanel.init(process.env.MIXPANEL_TOKEN);
const router = express.Router();

router.post("/kyc", async (req, res) => {
  const { aadhaarNumber, panNumber } = req.body;
  await prisma.user.update({ where: { id: req.user.id }, data: { aadhaarNumber, panNumber } });
  mp.track("kyc_submitted", { distinct_id: req.user.id, phone: req.user.phone });
  res.json({ ok: true });
});

export default router;
