import express from "express";
import "dotenv/config";
import { MongoClient, ObjectId } from "mongodb";
import cors from "cors";
import { createRemoteJWKSet, jwtVerify } from "jose";
import Stripe from "stripe";

const app = express();
const port = process.env.PORT || 8000;
const clientUrl = (process.env.CLIENT_URL || "http://localhost:3000").replace(/\/$/, "");
const databaseName = process.env.MONGODB_DB_NAME || "pizzahub";
const mongoUri = process.env.MONGODB_URI;
if (!mongoUri || !/^mongodb(\+srv)?:\/\//.test(mongoUri)) {
  console.error("MONGODB_URI is missing or invalid. Check your server .env file.");
  process.exit(1);
}
const mongoClient = new MongoClient(mongoUri);
const stripe = process.env.STRIPE_SECRET_KEY ? new Stripe(process.env.STRIPE_SECRET_KEY, { apiVersion: "2026-11-18.endive" }) : null;

let db;
let dbPromise;
let userCollection;
let menuItemsCollection;
let ordersCollection;
let transactionsCollection;
let remoteJwks;

const allowedOrigins = [
  clientUrl,
  ...(process.env.ADDITIONAL_CLIENT_URLS || "").split(",").map((value) => value.trim()).filter(Boolean),
];

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
    return callback(new Error("This origin is not allowed by the API CORS policy."));
  },
  methods: ["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization", "Stripe-Signature"],
}));

app.use(express.json({ limit: "8mb" }));

// Database connection is reused between warm Vercel function invocations.
async function connectToMongoDB() {
  if (db) return db;
  if (!dbPromise) {
    dbPromise = mongoClient.connect().then(async () => {
      db = mongoClient.db(databaseName);
      userCollection = db.collection("users");
      menuItemsCollection = db.collection("menuItems");
      ordersCollection = db.collection("orders");
      transactionsCollection = db.collection("transactions");

      await Promise.all([
        menuItemsCollection.createIndex({ vendorId: 1, createdAt: -1 }),
        menuItemsCollection.createIndex({ status: 1, isAvailable: 1, createdAt: -1 }),
        ordersCollection.createIndex({ customerId: 1, createdAt: -1 }),
        ordersCollection.createIndex({ vendorId: 1, status: 1, createdAt: -1 }),
        // A sparse unique key also prevents duplicate active orders during concurrent requests.
        ordersCollection.createIndex({ activeOrderKey: 1 }, { unique: true, sparse: true }),
        transactionsCollection.createIndex({ stripeSessionId: 1 }, { unique: true, sparse: true }),
      ]);

      console.log("You successfully connected to MongoDB!");
      return db;
    }).catch((error) => {
      dbPromise = null;
      throw error;
    });
  }
  return dbPromise;
}

app.get("/", (req, res) => {
  res.status(200).send({ success: true, message: "PizzaHub API is running." });
});

app.use(async (req, res, next) => {
  try {
    await connectToMongoDB();
    next();
  } catch (error) {
    console.error("MongoDB connection error:", error);
    res.status(500).send({ message: "Database connection failed." });
  }
});

const getRemoteJwks = () => {
  if (!remoteJwks) {
    remoteJwks = createRemoteJWKSet(new URL(`${clientUrl}/api/auth/jwks`));
  }
  return remoteJwks;
};

const findUserById = async (userId) => {
  if (!userId) return null;

  if (ObjectId.isValid(String(userId))) {
    const objectIdUser = await userCollection.findOne({ _id: new ObjectId(String(userId)) });
    if (objectIdUser) return objectIdUser;
  }

  const stringIdUser = await userCollection.findOne({ _id: String(userId) });
  if (stringIdUser) return stringIdUser;

  return userCollection.findOne({ id: String(userId) });
};

const updateUserById = async (userId, update) => {
  const user = await findUserById(userId);
  if (!user) return null;
  await userCollection.updateOne({ _id: user._id }, { $set: update });
  return { ...user, ...update };
};

const getUserId = (user) => String(user?._id || user?.id || "");

// JWT verification follows the Better Auth JWKS flow used in the lecture.
const verifyToken = async (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).send({ msg: "Unauthorized!" });
  }

  const token = authHeader.slice("Bearer ".length).trim();
  if (!token) return res.status(401).send({ msg: "Unauthorized!" });

  let payload;
  try {
    const result = await jwtVerify(token, getRemoteJwks());
    payload = result.payload;
  } catch (error) {
    // Invalid, expired, or incorrectly signed tokens are authentication errors.
    console.warn("JWT verification failed:", error.code || error.message);
    return res.status(401).send({ msg: "Invalid or expired token." });
  }
  
  
  try {
    const userId = payload.sub || payload.id;
    const user = await findUserById(userId);
    if (!user) return res.status(401).send({ msg: "User account was not found." });

    // Use the current MongoDB record, not a role or user ID sent by the browser.
    if (user.isBlocked) {
      return res.status(403).send({ msg: "This account is blocked. Contact the platform administrator." });
    }

    req.user = {
      id: getUserId(user),
      _id: user._id,
      email: user.email,
      name: user.name,
      image: user.image || "",
      role: user.role || "customer",
      isBlocked: Boolean(user.isBlocked),
      businessName: user.businessName || "",
      subscriptionPlan: user.subscriptionPlan || "free",
      subscriptionExpiresAt: user.subscriptionExpiresAt || null,
      stripeCustomerId: user.stripeCustomerId || null,
    };
    next();
  } catch (error) {
    console.error("Could not load authenticated user:", error);
    return res.status(500).send({ msg: "Could not verify the user account." });
  }
};

const allowRoles = (...roles) => (req, res, next) => {
  if (!req.user || !roles.includes(req.user.role)) {
    return res.status(403).send({ message: "You do not have permission to perform this action." });
  }
  next();
};

const validObjectId = (id) => ObjectId.isValid(String(id || ""));
const escapeRegex = (value) => String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const isPremiumUser = (user) => {
  if (user.subscriptionPlan !== "premium") return false;
  if (!user.subscriptionExpiresAt) return true;
  return new Date(user.subscriptionExpiresAt).getTime() > Date.now();
};
const safeUser = (user) => user ? ({
  id: getUserId(user),
  name: user.name || "",
  email: user.email || "",
  image: user.image || "",
  role: user.role || "customer",
  businessName: user.businessName || "",
  subscriptionPlan: user.subscriptionPlan || "free",
  subscriptionExpiresAt: user.subscriptionExpiresAt || null,
  isBlocked: Boolean(user.isBlocked),
}) : null;

const vendorSummary = (vendor) => vendor ? {
  name: vendor.name,
  image: vendor.image || "",
  businessName: vendor.businessName || "",
  subscriptionPlan: isPremiumUser({ subscriptionPlan: vendor.subscriptionPlan, subscriptionExpiresAt: vendor.subscriptionExpiresAt }) ? "premium" : "free",
} : null;

const attachVendor = async (item) => ({
  ...item,
  vendor: vendorSummary(await findUserById(item.vendorId)),
});

const attachVendors = async (items) => {
  const vendorIds = [...new Set(items.map((item) => String(item.vendorId || "")).filter(Boolean))];
  if (!vendorIds.length) return items.map((item) => ({ ...item, vendor: null }));

  const vendorObjectIds = vendorIds.filter(ObjectId.isValid).map((id) => new ObjectId(id));
  const vendors = await userCollection.find({
    $or: [
      { _id: { $in: [...vendorIds, ...vendorObjectIds] } },
      { id: { $in: vendorIds } },
    ],
  }).toArray();
  const vendorsById = new Map();
  for (const vendor of vendors) {
    for (const id of [vendor._id, vendor.id]) {
      if (id != null) vendorsById.set(String(id), vendor);
    }
  }

  return items.map((item) => ({
    ...item,
    vendor: vendorSummary(vendorsById.get(String(item.vendorId))),
  }));
};

const attachOrderDetails = async (order, includeCustomer = false) => {
  const item = validObjectId(order.itemId) ? await menuItemsCollection.findOne({ _id: new ObjectId(order.itemId) }) : null;
  const vendor = await findUserById(order.vendorId);
  const customer = includeCustomer ? await findUserById(order.customerId) : null;
  return {
    ...order,
    item: item ? { _id: String(item._id), itemName: item.itemName, category: item.category, price: item.price, images: item.images || [], location: item.location } : null,
    vendor: vendor ? { name: vendor.name, email: vendor.email, businessName: vendor.businessName || "" } : null,
    ...(includeCustomer ? { customer: customer ? { name: customer.name, email: customer.email, image: customer.image || "" } : null } : {}),
  };
};

const isImgBbUrl = (value) => {
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" && parsed.hostname === "i.ibb.co";
  } catch {
    return false;
  }
};

const activeItemsCount = (vendorId) => menuItemsCollection.countDocuments({
  vendorId,
  isAvailable: true,
  status: { $in: ["pending", "approved"] },
});

const validateMenuItem = (body) => {
  const itemName = String(body.itemName || "").trim();
  const category = String(body.category || "").trim();
  const description = String(body.description || "").trim();
  const location = String(body.location || "").trim();
  const price = Number(body.price);
  const images = Array.isArray(body.images) ? body.images.filter(isImgBbUrl).slice(0, 5) : [];
  const allowedCategories = ["Classic Pizzas", "Vegetarian Pizzas", "Meat Lovers", "Specialty / Gourmet Pizzas", "Sides & Appetizers", "Beverages & Desserts"];

  if (itemName.length < 2 || itemName.length > 80) return { error: "Item name must be between 2 and 80 characters." };
  if (!allowedCategories.includes(category)) return { error: "Choose a valid menu category." };
  if (description.length < 10 || description.length > 1000) return { error: "Description must be between 10 and 1000 characters." };
  if (!Number.isFinite(price) || price < 0.5 || price > 1000) return { error: "Enter a valid price." };
  if (location.length < 2 || location.length > 120) return { error: "Enter a valid restaurant location." };
  if (!images.length) return { error: "Upload at least one menu image." };
  return { value: { itemName, category, description, price: Number(price.toFixed(2)), location, images } };
};

// ---------------- Public Menu APIs ----------------

app.get("/menu-items", async (req, res) => {
  try {
    const { q = "", category = "", location = "", sort = "newest" } = req.query;
    const limit = Math.min(Math.max(Number(req.query.limit) || 18, 1), 60);
    const query = { status: "approved", isAvailable: true };
    if (q) query.itemName = { $regex: escapeRegex(q), $options: "i" };
    if (category && category !== "all") query.category = String(category);
    if (location) query.location = { $regex: escapeRegex(location), $options: "i" };

    let sortOption = { createdAt: -1 };
    if (sort === "price_asc") sortOption = { price: 1, createdAt: -1 };
    if (sort === "price_desc") sortOption = { price: -1, createdAt: -1 };

    const [rawItems, total] = await Promise.all([
      menuItemsCollection.find(query).sort(sortOption).limit(limit).toArray(),
      menuItemsCollection.countDocuments(query),
    ]);
    let items = await attachVendors(rawItems);
    if (sort === "featured") {
      items.sort((a, b) => Number(b.vendor?.subscriptionPlan === "premium") - Number(a.vendor?.subscriptionPlan === "premium") || new Date(b.createdAt) - new Date(a.createdAt));
    }
    return res.status(200).send({ items, total });
  } catch (error) {
    console.error("Fetch menu error:", error);
    return res.status(500).send({ message: "Failed to fetch menu items." });
  }
});

app.get("/menu-items/:id", verifyToken, async (req, res) => {
  try {
    if (!validObjectId(req.params.id)) return res.status(400).send({ message: "Invalid menu item ID." });
    const item = await menuItemsCollection.findOne({ _id: new ObjectId(req.params.id), status: "approved", isAvailable: true });
    if (!item) return res.status(404).send({ message: "Menu item not found or not available." });
    return res.send({ item: await attachVendor(item) });
  } catch (error) {
    console.error("Menu details error:", error);
    return res.status(500).send({ message: "Failed to fetch menu item." });
  }
});

// ImgBB key stays on the server; the browser sends a selected file as base64.
app.post("/uploads/image", verifyToken, allowRoles("vendor"), async (req, res) => {
  try {
    if (!process.env.IMGBB_API_KEY) return res.status(503).send({ message: "ImgBB is not configured on the server." });
    const image = String(req.body.image || "");
    const name = String(req.body.name || "menu-image").replace(/[^a-zA-Z0-9._-]/g, "-").slice(0, 80);
    if (!image || image.length > 7_000_000) return res.status(400).send({ message: "Choose an image smaller than 5 MB." });

    const form = new FormData();
    form.append("image", image);
    form.append("name", name);
    const uploadResponse = await fetch(`https://api.imgbb.com/1/upload?key=${encodeURIComponent(process.env.IMGBB_API_KEY)}`, {
      method: "POST",
      body: form,
    });
    const uploadResult = await uploadResponse.json();
    if (!uploadResponse.ok || !uploadResult.success) {
      console.error("ImgBB upload failed:", uploadResult.error?.message || uploadResponse.statusText);
      return res.status(502).send({ message: "Image upload failed. Please try another image." });
    }
    return res.status(201).send({ url: uploadResult.data.display_url || uploadResult.data.url });
  } catch (error) {
    console.error("ImgBB upload error:", error);
    return res.status(500).send({ message: "Could not upload the selected image." });
  }
});

// Profile image uploads are available to all authenticated, non-blocked accounts.
// The ImgBB API key stays on the server; the browser only sends the image as base64.
app.post("/uploads/profile-image", verifyToken, async (req, res) => {
  try {
    if (!process.env.IMGBB_API_KEY) {
      return res.status(503).send({ message: "ImgBB is not configured on the server." });
    }

    const image = String(req.body.image || "");
    const name = String(req.body.name || "profile-image")
      .replace(/[^a-zA-Z0-9._-]/g, "-")
      .slice(0, 80);

    if (!image || image.length > 7_000_000) {
      return res.status(400).send({ message: "Choose an image smaller than 5 MB." });
    }

    const form = new FormData();
    form.append("image", image);
    form.append("name", name);
    const uploadResponse = await fetch(
      `https://api.imgbb.com/1/upload?key=${encodeURIComponent(process.env.IMGBB_API_KEY)}`,
      { method: "POST", body: form },
    );
    const uploadResult = await uploadResponse.json();

    if (!uploadResponse.ok || !uploadResult.success) {
      console.error("ImgBB profile upload failed:", uploadResult.error?.message || uploadResponse.statusText);
      return res.status(502).send({ message: "Profile image upload failed. Please try another image." });
    }

    return res.status(201).send({ url: uploadResult.data.display_url || uploadResult.data.url });
  } catch (error) {
    console.error("ImgBB profile upload error:", error);
    return res.status(500).send({ message: "Could not upload the profile image." });
  }
});

// ---------------- Vendor Menu APIs ----------------

app.get("/vendor/menu-items", verifyToken, allowRoles("vendor"), async (req, res) => {
  try {
    const items = await menuItemsCollection.find({ vendorId: req.user.id }).sort({ createdAt: -1 }).toArray();
    return res.send(items);
  } catch (error) {
    console.error("Vendor menu fetch error:", error);
    return res.status(500).send({ message: "Failed to fetch your menu items." });
  }
});

app.post("/vendor/menu-items", verifyToken, allowRoles("vendor"), async (req, res) => {
  try {
    const validation = validateMenuItem(req.body);
    if (validation.error) return res.status(400).send({ message: validation.error });

    if (!isPremiumUser(req.user)) {
      const count = await activeItemsCount(req.user.id);
      if (count >= 3) {
        return res.status(403).send({ message: "Your Free plan allows up to 3 active menu items. Upgrade to Premium to add more." });
      }
    }

    const menuItem = {
      ...validation.value,
      vendorId: req.user.id,
      status: "pending",
      isAvailable: true,
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    const result = await menuItemsCollection.insertOne(menuItem);
    return res.status(201).send({ success: true, itemId: String(result.insertedId), message: "Menu item submitted for review." });
  } catch (error) {
    console.error("Create menu item error:", error);
    return res.status(500).send({ message: "Failed to create menu item." });
  }
});

app.patch("/vendor/menu-items/:id", verifyToken, allowRoles("vendor"), async (req, res) => {
  try {
    if (!validObjectId(req.params.id)) return res.status(400).send({ message: "Invalid menu item ID." });
    const item = await menuItemsCollection.findOne({ _id: new ObjectId(req.params.id), vendorId: req.user.id });
    if (!item) return res.status(404).send({ message: "Your menu item was not found." });

    const allowed = {};
    for (const field of ["itemName", "category", "description", "price", "location", "images", "isAvailable"]) {
      if (Object.prototype.hasOwnProperty.call(req.body, field)) allowed[field] = req.body[field];
    }
    if (!Object.keys(allowed).length) return res.status(400).send({ message: "No editable fields were provided." });

    if (allowed.isAvailable === true && item.isAvailable === false && !isPremiumUser(req.user)) {
      const count = await activeItemsCount(req.user.id);
      if (count >= 3) return res.status(403).send({ message: "Your Free plan allows up to 3 active menu items." });
    }

    if (allowed.status || allowed.vendorId || allowed.createdAt) {
      return res.status(400).send({ message: "Approval status and ownership cannot be changed by a vendor." });
    }
    if (allowed.itemName !== undefined && (String(allowed.itemName).trim().length < 2 || String(allowed.itemName).trim().length > 80)) return res.status(400).send({ message: "Invalid item name." });
    if (allowed.price !== undefined && (!Number.isFinite(Number(allowed.price)) || Number(allowed.price) < 0.5 || Number(allowed.price) > 1000)) return res.status(400).send({ message: "Invalid price." });
    const allowedCategories = ["Classic Pizzas", "Vegetarian Pizzas", "Meat Lovers", "Specialty / Gourmet Pizzas", "Sides & Appetizers", "Beverages & Desserts"];
    if (allowed.category !== undefined && !allowedCategories.includes(allowed.category)) return res.status(400).send({ message: "Invalid category." });
    if (allowed.description !== undefined && (String(allowed.description).trim().length < 10 || String(allowed.description).trim().length > 1000)) return res.status(400).send({ message: "Invalid description." });
    if (allowed.location !== undefined && (String(allowed.location).trim().length < 2 || String(allowed.location).trim().length > 120)) return res.status(400).send({ message: "Invalid location." });
    if (allowed.isAvailable !== undefined && typeof allowed.isAvailable !== "boolean") return res.status(400).send({ message: "Availability must be true or false." });
    if (allowed.images !== undefined && (!Array.isArray(allowed.images) || allowed.images.length < 1 || allowed.images.length > 5 || allowed.images.some((url) => !isImgBbUrl(url)))) return res.status(400).send({ message: "Images must be uploaded through ImgBB." });

    allowed.updatedAt = new Date();
    const result = await menuItemsCollection.updateOne({ _id: item._id, vendorId: req.user.id }, { $set: allowed });
    return res.send({ success: true, result });
  } catch (error) {
    console.error("Vendor menu update error:", error);
    return res.status(500).send({ message: "Failed to update menu item." });
  }
});

app.delete("/vendor/menu-items/:id", verifyToken, allowRoles("vendor"), async (req, res) => {
  try {
    if (!validObjectId(req.params.id)) return res.status(400).send({ message: "Invalid menu item ID." });
    const result = await menuItemsCollection.deleteOne({ _id: new ObjectId(req.params.id), vendorId: req.user.id });
    if (!result.deletedCount) return res.status(404).send({ message: "Your menu item was not found." });
    return res.send({ success: true, message: "Menu item deleted." });
  } catch (error) {
    console.error("Vendor menu delete error:", error);
    return res.status(500).send({ message: "Failed to delete menu item." });
  }
});

// ---------------- Customer Order APIs ----------------

app.post("/orders", verifyToken, allowRoles("customer"), async (req, res) => {
  try {
    const { itemId, deliveryDate, deliveryAddress, message = "" } = req.body;
    if (!validObjectId(itemId)) return res.status(400).send({ message: "Invalid menu item ID." });
    if (!deliveryDate || !/^\d{4}-\d{2}-\d{2}$/.test(String(deliveryDate))) return res.status(400).send({ message: "Choose a valid delivery date." });
    const today = new Date().toISOString().slice(0, 10);
    if (String(deliveryDate) < today) return res.status(400).send({ message: "Delivery date cannot be in the past." });
    const cleanAddress = String(deliveryAddress || "").trim();
    if (cleanAddress.length < 8 || cleanAddress.length > 300) return res.status(400).send({ message: "Delivery address must be between 8 and 300 characters." });
    if (String(message).length > 500) return res.status(400).send({ message: "Message is too long." });

    const item = await menuItemsCollection.findOne({ _id: new ObjectId(itemId), status: "approved", isAvailable: true });
    if (!item) return res.status(404).send({ message: "This menu item is not available for ordering." });
    if (item.vendorId === req.user.id) return res.status(403).send({ message: "You cannot order your own menu item." });

    const duplicate = await ordersCollection.findOne({
      customerId: req.user.id,
      itemId: String(item._id),
      deliveryDate: String(deliveryDate),
      status: { $in: ["pending", "accepted"] },
    });
    if (duplicate) return res.status(409).send({ message: "You already have an active order for this item and delivery date." });

    const order = {
      itemId: String(item._id),
      vendorId: item.vendorId,
      customerId: req.user.id,
      deliveryDate: String(deliveryDate),
      deliveryAddress: cleanAddress,
      message: String(message).trim(),
      status: "pending",
      activeOrderKey: `${req.user.id}:${String(item._id)}:${String(deliveryDate)}`,
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    const result = await ordersCollection.insertOne(order);
    return res.status(201).send({ success: true, orderId: String(result.insertedId), message: "Order request placed successfully." });
  } catch (error) {
    if (error?.code === 11000) return res.status(409).send({ message: "You already have an active order for this item and delivery date." });
    console.error("Create order error:", error);
    return res.status(500).send({ message: "Failed to place your order." });
  }
});

app.get("/orders/my", verifyToken, allowRoles("customer"), async (req, res) => {
  try {
    const orders = await ordersCollection.find({ customerId: req.user.id }).sort({ createdAt: -1 }).toArray();
    return res.send(await Promise.all(orders.map((order) => attachOrderDetails(order))));
  } catch (error) {
    console.error("Customer orders fetch error:", error);
    return res.status(500).send({ message: "Failed to fetch your orders." });
  }
});

app.patch("/orders/:id/cancel", verifyToken, allowRoles("customer"), async (req, res) => {
  try {
    if (!validObjectId(req.params.id)) return res.status(400).send({ message: "Invalid order ID." });
    const result = await ordersCollection.updateOne(
      { _id: new ObjectId(req.params.id), customerId: req.user.id, status: "pending" },
      { $set: { status: "cancelled", updatedAt: new Date() }, $unset: { activeOrderKey: "" } },
    );
    if (!result.modifiedCount) return res.status(409).send({ message: "Only your pending orders can be cancelled." });
    return res.send({ success: true, message: "Order cancelled." });
  } catch (error) {
    console.error("Order cancel error:", error);
    return res.status(500).send({ message: "Failed to cancel order." });
  }
});

// ---------------- Vendor Order APIs ----------------

app.get("/vendor/orders", verifyToken, allowRoles("vendor"), async (req, res) => {
  try {
    const orders = await ordersCollection.find({ vendorId: req.user.id }).sort({ createdAt: -1 }).toArray();
    return res.send(await Promise.all(orders.map((order) => attachOrderDetails(order, true))));
  } catch (error) {
    console.error("Vendor orders fetch error:", error);
    return res.status(500).send({ message: "Failed to fetch customer orders." });
  }
});

app.patch("/vendor/orders/:id/status", verifyToken, allowRoles("vendor"), async (req, res) => {
  try {
    const { status } = req.body;
    if (!validObjectId(req.params.id)) return res.status(400).send({ message: "Invalid order ID." });
    if (!["accepted", "rejected"].includes(status)) return res.status(400).send({ message: "Choose Accepted or Rejected." });
    const result = await ordersCollection.updateOne(
      { _id: new ObjectId(req.params.id), vendorId: req.user.id, status: "pending" },
      {
        $set: { status, updatedAt: new Date() },
        ...(status === "rejected" ? { $unset: { activeOrderKey: "" } } : {}),
      },
    );
    if (!result.modifiedCount) return res.status(409).send({ message: "This pending order was not found or has already been updated." });
    return res.send({ success: true, message: `Order ${status}.` });
  } catch (error) {
    console.error("Vendor order update error:", error);
    return res.status(500).send({ message: "Failed to update order status." });
  }
});

// ---------------- Customer Favorites (stored on the user document) ----------------

app.get("/favorites", verifyToken, allowRoles("customer"), async (req, res) => {
  try {
    const user = await findUserById(req.user.id);
    const ids = Array.isArray(user?.favorites) ? user.favorites : [];
    const objectIds = ids.filter(validObjectId).map((id) => new ObjectId(id));
    const items = objectIds.length
      ? await menuItemsCollection.find({ _id: { $in: objectIds }, status: "approved", isAvailable: true }).sort({ createdAt: -1 }).toArray()
      : [];
    return res.send(await Promise.all(items.map(attachVendor)));
  } catch (error) {
    console.error("Favorites fetch error:", error);
    return res.status(500).send({ message: "Failed to fetch your favourites." });
  }
});

app.post("/favorites/:id", verifyToken, allowRoles("customer"), async (req, res) => {
  try {
    if (!validObjectId(req.params.id)) return res.status(400).send({ message: "Invalid menu item ID." });
    const item = await menuItemsCollection.findOne({ _id: new ObjectId(req.params.id), status: "approved", isAvailable: true });
    if (!item) return res.status(404).send({ message: "Menu item not found." });
    const user = await findUserById(req.user.id);
    if (!user) return res.status(404).send({ message: "Customer account was not found." });

    const update = Array.isArray(user.favorites)
      ? { $addToSet: { favorites: String(item._id) }, $set: { updatedAt: new Date() } }
      : { $set: { favorites: [String(item._id)], updatedAt: new Date() } };
    const result = await userCollection.updateOne({ _id: user._id }, update);
    if (!result.matchedCount) return res.status(404).send({ message: "Customer account was not found." });
    return res.send({ success: true, message: "Added to favourites." });
  } catch (error) {
    console.error("Add favourite error:", error);
    return res.status(500).send({ message: "Could not save this favourite." });
  }
});

app.delete("/favorites/:id", verifyToken, allowRoles("customer"), async (req, res) => {
  try {
    if (!validObjectId(req.params.id)) return res.status(400).send({ message: "Invalid menu item ID." });
    const user = await findUserById(req.user.id);
    if (!user) return res.status(404).send({ message: "Customer account was not found." });

    const update = Array.isArray(user.favorites)
      ? { $pull: { favorites: String(req.params.id) }, $set: { updatedAt: new Date() } }
      : { $set: { favorites: [], updatedAt: new Date() } };
    const result = await userCollection.updateOne({ _id: user._id }, update);
    if (!result.matchedCount) return res.status(404).send({ message: "Customer account was not found." });
    return res.send({ success: true, message: "Removed from favourites." });
  } catch (error) {
    console.error("Remove favourite error:", error);
    return res.status(500).send({ message: "Could not remove this favourite." });
  }
});

// ---------------- Dashboard Summary APIs ----------------

app.get("/dashboard/overview", verifyToken, async (req, res) => {
  try {
    if (req.user.role === "vendor") {
      const [totalMenuItems, activeMenuItems, orderCounts] = await Promise.all([
        menuItemsCollection.countDocuments({ vendorId: req.user.id }),
        menuItemsCollection.countDocuments({ vendorId: req.user.id, isAvailable: true, status: { $in: ["pending", "approved"] } }),
        ordersCollection.aggregate([
          { $match: { vendorId: req.user.id } },
          { $group: { _id: "$status", count: { $sum: 1 } } },
        ]).toArray(),
      ]);
      const orderBreakdown = Object.fromEntries(orderCounts.map(({ _id, count }) => [_id, count]));
      const totalOrders = orderCounts.reduce((total, { count }) => total + count, 0);
      const pendingOrders = orderBreakdown.pending || 0;
      const acceptedOrders = orderBreakdown.accepted || 0;
      const rejectedOrders = orderBreakdown.rejected || 0;
      const cancelledOrders = orderBreakdown.cancelled || 0;
      return res.send({ stats: { totalMenuItems, activeMenuItems, totalOrders, pendingOrders, acceptedOrders, rejectedOrders, subscriptionPlan: isPremiumUser(req.user) ? "premium" : "free", orderBreakdown: { pending: pendingOrders, accepted: acceptedOrders, rejected: rejectedOrders, cancelled: cancelledOrders } } });
    }

    if (req.user.role === "customer") {
      const orderCounts = await ordersCollection.aggregate([
        { $match: { customerId: req.user.id } },
        { $group: { _id: "$status", count: { $sum: 1 } } },
      ]).toArray();
      const orderBreakdown = Object.fromEntries(orderCounts.map(({ _id, count }) => [_id, count]));
      const totalOrders = orderCounts.reduce((total, { count }) => total + count, 0);
      const pendingOrders = orderBreakdown.pending || 0;
      const acceptedOrders = orderBreakdown.accepted || 0;
      const rejectedOrders = orderBreakdown.rejected || 0;
      const cancelledOrders = orderBreakdown.cancelled || 0;
      return res.send({ stats: { totalOrders, pendingOrders, acceptedOrders, rejectedOrders, cancelledOrders } });
    }

    if (req.user.role === "admin") {
      const [totalUsers, totalVendors, totalCustomers, totalMenuItems, pendingMenuItems, totalTransactions] = await Promise.all([
        userCollection.countDocuments({}),
        userCollection.countDocuments({ role: "vendor" }),
        userCollection.countDocuments({ role: "customer" }),
        menuItemsCollection.countDocuments({}),
        menuItemsCollection.countDocuments({ status: "pending" }),
        transactionsCollection.countDocuments({}),
      ]);
      return res.send({ stats: { totalUsers, totalVendors, totalCustomers, totalMenuItems, pendingMenuItems, totalTransactions } });
    }

    return res.status(403).send({ message: "Your role cannot access this dashboard." });
  } catch (error) {
    console.error("Dashboard overview error:", error);
    return res.status(500).send({ message: "Failed to load dashboard overview." });
  }
});

// ---------------- Admin APIs ----------------

app.get("/admin/users", verifyToken, allowRoles("admin"), async (req, res) => {
  try {
    const q = String(req.query.q || "").trim();
    const role = String(req.query.role || "all");
    const query = {};
    if (["customer", "vendor", "admin"].includes(role)) query.role = role;
    if (q) {
      const regex = new RegExp(escapeRegex(q), "i");
      query.$or = [{ name: regex }, { email: regex }];
    }
    const users = await userCollection.find(query).sort({ createdAt: -1 }).limit(150).toArray();
    return res.send(users.map(safeUser));
  } catch (error) {
    console.error("Admin users fetch error:", error);
    return res.status(500).send({ message: "Failed to fetch users." });
  }
});

app.patch("/admin/users/:id/block", verifyToken, allowRoles("admin"), async (req, res) => {
  try {
    const target = await findUserById(req.params.id);
    if (!target) return res.status(404).send({ message: "User not found." });
    if (getUserId(target) === req.user.id) return res.status(400).send({ message: "You cannot block your own admin account." });
    if (target.role === "admin") return res.status(403).send({ message: "Admin accounts cannot be blocked from this screen." });
    if (typeof req.body.blocked !== "boolean") return res.status(400).send({ message: "A blocked boolean value is required." });
    await userCollection.updateOne({ _id: target._id }, { $set: { isBlocked: req.body.blocked, updatedAt: new Date() } });
    return res.send({ success: true, message: req.body.blocked ? "User blocked." : "User unblocked." });
  } catch (error) {
    console.error("Block user error:", error);
    return res.status(500).send({ message: "Failed to update user status." });
  }
});

app.get("/admin/menu-items", verifyToken, allowRoles("admin"), async (req, res) => {
  try {
    const q = String(req.query.q || "").trim();
    const status = String(req.query.status || "all");
    const query = {};
    if (["pending", "approved", "rejected", "inactive"].includes(status)) query.status = status;
    if (q) {
      const regex = new RegExp(escapeRegex(q), "i");
      query.$or = [{ itemName: regex }, { location: regex }, { category: regex }];
    }
    const items = await menuItemsCollection.find(query).sort({ createdAt: -1 }).limit(150).toArray();
    return res.send(await Promise.all(items.map(attachVendor)));
  } catch (error) {
    console.error("Admin menu fetch error:", error);
    return res.status(500).send({ message: "Failed to fetch submitted menu items." });
  }
});

app.patch("/admin/menu-items/:id/review", verifyToken, allowRoles("admin"), async (req, res) => {
  try {
    if (!validObjectId(req.params.id)) return res.status(400).send({ message: "Invalid menu item ID." });
    const { status } = req.body;
    if (!["approved", "rejected", "inactive"].includes(status)) return res.status(400).send({ message: "Invalid menu item status." });
    const result = await menuItemsCollection.updateOne(
      { _id: new ObjectId(req.params.id) },
      { $set: { status, reviewedAt: new Date(), updatedAt: new Date() } },
    );
    if (!result.matchedCount) return res.status(404).send({ message: "Menu item not found." });
    return res.send({ success: true, message: `Menu item marked ${status}.` });
  } catch (error) {
    console.error("Review menu item error:", error);
    return res.status(500).send({ message: "Failed to review menu item." });
  }
});

app.delete("/admin/menu-items/:id", verifyToken, allowRoles("admin"), async (req, res) => {
  try {
    if (!validObjectId(req.params.id)) return res.status(400).send({ message: "Invalid menu item ID." });
    const result = await menuItemsCollection.deleteOne({ _id: new ObjectId(req.params.id) });
    if (!result.deletedCount) return res.status(404).send({ message: "Menu item not found." });
    return res.send({ success: true, message: "Menu item deleted." });
  } catch (error) {
    console.error("Admin delete menu item error:", error);
    return res.status(500).send({ message: "Failed to delete menu item." });
  }
});

app.get("/admin/transactions", verifyToken, allowRoles("admin"), async (req, res) => {
  try {
    const transactions = await transactionsCollection.find({}).sort({ createdAt: -1 }).limit(250).toArray();
    const result = await Promise.all(transactions.map(async (transaction) => {
      const vendor = await findUserById(transaction.vendorId);
      return {
        ...transaction,
        vendor: vendor ? { name: vendor.name, email: vendor.email, businessName: vendor.businessName || "" } : null,
      };
    }));
    return res.send(result);
  } catch (error) {
    console.error("Admin transactions fetch error:", error);
    return res.status(500).send({ message: "Failed to fetch transactions." });
  }
});

// ---------------- Profile APIs ----------------

app.get("/profile", verifyToken, async (req, res) => {
  try {
    const user = await findUserById(req.user.id);
    return res.send({ user: safeUser(user) });
  } catch (error) {
    console.error("Profile fetch error:", error);
    return res.status(500).send({ message: "Failed to fetch profile." });
  }
});

app.patch("/profile", verifyToken, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const image = String(req.body.image || "").trim();
    if (name.length < 2 || name.length > 80) return res.status(400).send({ message: "Name must be between 2 and 80 characters." });
    if (image && !/^https:\/\//i.test(image)) return res.status(400).send({ message: "Profile image must be an HTTPS URL." });

    const update = { name, image, updatedAt: new Date() };
    if (req.user.role === "vendor" && Object.prototype.hasOwnProperty.call(req.body, "businessName")) {
      const businessName = String(req.body.businessName || "").trim();
      if (businessName.length > 100) return res.status(400).send({ message: "Business name is too long." });
      update.businessName = businessName;
    }

    // role, isBlocked and subscription fields are intentionally ignored.
    await userCollection.updateOne({ _id: req.user._id }, { $set: update });
    return res.send({ success: true, message: "Profile updated." });
  } catch (error) {
    console.error("Profile update error:", error);
    return res.status(500).send({ message: "Failed to update profile." });
  }
});

// ---------------- Stripe Payment Verification ----------------

// Next.js creates the Checkout Session. This Express route verifies a completed
// one-time payment, saves the transaction, and then grants Lifetime Premium.
const requireStripe = (req, res, next) => {
  if (!stripe) {
    return res.status(503).send({ success: false, verified: false, message: "Stripe is not configured on the server." });
  }
  next();
};

app.post(
  "/payments/checkout-verify",
  verifyToken,
  allowRoles("vendor"),
  requireStripe,
  async (req, res) => {
    try {
      const { sessionId } = req.body || {};
      if (typeof sessionId !== "string" || !sessionId.startsWith("cs_")) {
        return res.status(400).send({ success: false, verified: false, message: "A valid Checkout Session ID is required." });
      }

      // Retrieve the real Checkout Session from Stripe; never trust client payment claims.
      const session = await stripe.checkout.sessions.retrieve(sessionId);
      const {
        id, mode, status, payment_status, customer_email, customer_details,
        metadata, payment_intent, amount_total, currency, client_reference_id,
      } = session;

      const sessionUserId = String(metadata?.userId || "");
      if (!sessionUserId || sessionUserId !== req.user.id || String(client_reference_id || "") !== req.user.id) {
        return res.status(403).send({ success: false, verified: false, message: "This payment session does not belong to your account." });
      }
      if (metadata?.plan !== "premium" || metadata?.access !== "lifetime") {
        return res.status(400).send({ success: false, verified: false, message: "This is not a PizzaHub Lifetime Premium payment." });
      }

      const stripeEmail = String(customer_email || customer_details?.email || "").trim().toLowerCase();
      if (!stripeEmail || stripeEmail !== String(req.user.email || "").trim().toLowerCase()) {
        return res.status(403).send({ success: false, verified: false, message: "The Checkout email does not match your account." });
      }

      // Lifetime Premium is a one-time Checkout payment, not a recurring subscription.
      if (mode !== "payment" || status !== "complete" || payment_status !== "paid" || !Number.isInteger(amount_total) || amount_total <= 0) {
        return res.status(400).send({ success: false, verified: false, message: "Payment is not complete. Lifetime Premium has not been activated." });
      }

      const vendor = await findUserById(req.user.id);
      if (!vendor || vendor.role !== "vendor" || vendor.isBlocked) {
        return res.status(403).send({ success: false, verified: false, message: "This vendor account cannot activate Premium." });
      }

      // Idempotency: reloading the success page must not create a second transaction.
      const existingPayment = await transactionsCollection.findOne({ stripeSessionId: id });
      if (existingPayment) {
        if (String(existingPayment.vendorId) !== req.user.id) {
          return res.status(403).send({ success: false, verified: false, message: "This transaction belongs to another vendor." });
        }
        await userCollection.updateOne(
          { _id: vendor._id, role: "vendor", isBlocked: { $ne: true } },
          { $set: { subscriptionPlan: "premium", subscriptionExpiresAt: null, updatedAt: new Date() }, $unset: { stripeSubscriptionId: "" } },
        );
        return res.send({ success: true, verified: true, alreadyVerified: true, message: "Payment was already verified. Your Lifetime Premium access is active." });
      }

      const payment = {
        vendorId: req.user.id,
        plan: "premium",
        access: "lifetime",
        amount: Number((amount_total / 100).toFixed(2)),
        currency: String(currency || "usd").toLowerCase(),
        stripeSessionId: id,
        stripeSubscriptionId: null,
        status: "paid",
        customer_email: stripeEmail,
        paymentIntent: typeof payment_intent === "string" ? payment_intent : payment_intent?.id || null,
        createdAt: new Date(),
      };

      // Save the verified transaction first. A retry can safely finish the user update.
      await transactionsCollection.insertOne(payment);

      const updateResult = await userCollection.updateOne(
        { _id: vendor._id, role: "vendor", isBlocked: { $ne: true } },
        {
          $set: {
            subscriptionPlan: "premium",
            subscriptionExpiresAt: null,
            updatedAt: new Date(),
          },
          $unset: { stripeSubscriptionId: "" },
        },
      );

      if (!updateResult.matchedCount) {
        return res.status(404).send({ success: false, verified: false, message: "Payment was saved, but the vendor account could not be updated. Retry verification." });
      }

      return res.send({
        success: true,
        verified: true,
        message: "Payment verified. Your Lifetime Premium access is now active.",
        payment: {
          sessionId: id,
          customer_email: stripeEmail,
          status,
          payment_status,
          payment_intent,
          amount: payment.amount,
          currency: payment.currency,
        },
      });
    } catch (error) {
      if (error?.code === 11000) {
        const { sessionId } = req.body || {};
        const existingPayment = await transactionsCollection.findOne({ stripeSessionId: sessionId });
        if (existingPayment && String(existingPayment.vendorId) === req.user.id) {
          const vendor = await findUserById(req.user.id);
          if (vendor) {
            await userCollection.updateOne(
              { _id: vendor._id, role: "vendor", isBlocked: { $ne: true } },
              { $set: { subscriptionPlan: "premium", subscriptionExpiresAt: null, updatedAt: new Date() }, $unset: { stripeSubscriptionId: "" } },
            );
          }
          return res.send({ success: true, verified: true, alreadyVerified: true, message: "Payment was already verified. Your Lifetime Premium access is active." });
        }
        return res.status(409).send({ success: false, verified: false, message: "This Checkout Session has already been used." });
      }

      console.error("Payment verification error:", error);
      return res.status(500).send({ success: false, verified: false, message: "Payment verification failed. Please try again." });
    }
  },
);

// ---------------- Error Handling ----------------

app.use((error, req, res, next) => {
  console.error("Unhandled API error:", error);
  if (res.headersSent) return next(error);
  return res.status(500).send({ message: "Unexpected server error. Please try again." });
});

if (process.env.NODE_ENV !== "production") {
  app.listen(port, () => {
    console.log(`PizzaHub API is running on port ${port}`);
  });
}

export default app;
