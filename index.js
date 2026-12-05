require('dotenv').config();
const express = require('express');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const bcrypt = require('bcryptjs'); 
const { Pool } = require('pg');
const path = require('path');
const app = express();

app.use(bodyParser.json({
  verify: (req, res, buf) => {
    req.rawBody = buf;
  }
}));




app.use(cors());
app.use(express.urlencoded({ extended: true }));
// 🔥 ДОБАВЛЕНО ТОЧЕЧНО: Раздача папки public для сайта-лендинга
// 🟢 ИСПРАВЛЕНО: Включен принудительный парсинг расширений файлов (.html, .css) для папки public
app.use(express.static(path.join(__dirname, 'public'), { extensions: ['html', 'htm'] }));


const JWT_SECRET = process.env.JWT_SECRET || 'supersecretkey';
const PORT = parseInt(process.env.PORT, 10) || 10000;


// Настройка пула подключений к Supabase (PostgreSQL)
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// Проверка работоспособности сервера (Health Check)
app.get('/api/health', (req, res) => {
  res.json({ ok: true });
});

// Настройка Multer для приема изображений авто
const multer = require('multer');
const upload = multer({
  limits: { fileSize: 5 * 1024 * 1024 }, 
  storage: multer.memoryStorage()
});

// 🚀 POST /api/upload/car-photo — Загрузка фотографии автомобиля
app.post('/api/upload/car-photo', upload.single('photo'), async (req, res) => {
  try {
    if (!req.file) {
      return res.json({ ok: false, error: 'Файл не завантажено' });
    }
    const base64Image = `data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`;
    res.json({ ok: true, carPhotoUrl: base64Image });
  } catch (err) {
    console.error('Upload error:', err.message);
    res.json({ ok: false, error: 'Помилка сервера при завантаженні фото: ' + err.message });
  }
});

// ==========================================
// 🔐 БЛОК АВТОРИЗАЦИИ И ПОЛЬЗОВАТЕЛЕЙ
// ==========================================

app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, phone, role, password, carMake, plateNumber, deviceId } = req.body;
    if (!name || !phone || !password || !role || !deviceId) {
      return res.json({ ok: false, error: 'Заповніть обов\'язкові поля та ID пристрою!' });
    }
    
    const checkUser = await pool.query('SELECT id FROM users WHERE phone = \$1', [phone]);
    if (checkUser.rows.length > 0) return res.json({ ok: false, error: 'Користувач вже зареєстрований!' });
    
    const checkDevice = await pool.query('SELECT id FROM device_trials WHERE device_id = \$1', [deviceId]);
    if (checkDevice.rows.length === 0) {
      await pool.query('INSERT INTO device_trials (device_id, first_registered_at) VALUES (\$1, NOW())', [deviceId]);
    }
    const password_hash = await bcrypt.hash(password, 10);
    
    const result = await pool.query(
      `INSERT INTO users (name, phone, password_hash, role, car_make, plate_number, is_verified, device_id) 
       VALUES ($1, $2, $3, $4, $5, $6, true, $7) RETURNING id`,
      [name, phone, password_hash, role, carMake || null, plateNumber || null, deviceId]
    );
    res.json({ ok: true, userId: result.rows.id });
  } catch (err) {
    console.error('Registration error:', err.message);
    res.json({ ok: false, error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { phone, password } = req.body;
    if (!phone || !password) {
      return res.json({ ok: false, error: 'Заповніть всі поля!' });
    }
    
    const result = await pool.query('SELECT * FROM users WHERE phone = $1', [phone]);
    if (result.rows.length === 0) {
      return res.json({ ok: false, error: 'Користувача не знайдено' });
    }
    
    const user = result.rows[0]; 
    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) {
      return res.json({ ok: false, error: 'Невірний пароль' });
    }
    
    const token = jwt.sign(
      { id: user.id, role: user.role, isAdmin: user.is_admin || false }, 
      JWT_SECRET, 
      { expiresIn: '7d' }
    );
    
    res.json({ ok: true, token, role: user.role, isAdmin: user.is_admin || false });
  } catch (err) {
    console.error('Login error:', err.message);
    res.json({ ok: false, error: 'Помилка сервера: ' + err.message });
  }
});

// ==========================================
// 🔐 ИСПРАВЛЕНО: Роут профиля с жестким контролем триал-периода (Без бесконечных обновлений!)
// ==========================================
app.get('/api/profile', async (req, res) => {
  try {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return res.json({ ok: false, error: 'Нет токена' });
    const token = authHeader.replace(/^Bearer\s+/, '').trim(); 
    const decoded = jwt.verify(token, JWT_SECRET);
    
    const result = await pool.query(
      `SELECT u.id, u.name, u.phone, u.role, u.car_make, u.plate_number, 
              u.subscription_expires_at, u.device_id, u.is_verified,
              d.first_registered_at
       FROM users u
       LEFT JOIN device_trials d ON u.device_id = d.device_id
       WHERE u.id = $1`,
      [decoded.id]
    );
    
    if (result.rows.length === 0) return res.json({ ok: false, error: 'Користувача не знайдено' });
    const user = result.rows[0];
    
    const now = new Date();
    const subscriptionExpiresAt = user.subscription_expires_at ? new Date(user.subscription_expires_at) : null;
    
    let daysLeft = 0;
    let isBlocked = false;

    // 🟢 КРИТИЧЕСКИЙ ФИКС: Если устройство найдено в базе — берем его оригинальную дату, если нет — триал равен 0 дней!
    if (user.first_registered_at) {
      const deviceRegisteredAt = new Date(user.first_registered_at);
      const trialPeriodMs = 30 * 24 * 60 * 60 * 1000; // 30 дней триала
      const trialExpiryDate = new Date(deviceRegisteredAt.getTime() + trialPeriodMs);

      if (subscriptionExpiresAt && now < subscriptionExpiresAt) {
        // 1. Если есть активная оплаченная подписка Monobank
        const msLeft = subscriptionExpiresAt - now;
        daysLeft = Math.ceil(msLeft / (1000 * 24 * 60 * 60));
        isBlocked = false;
      } else if (now < trialExpiryDate) {
        // 2. Если оплата кончилась, но 30-дневный триал устройства еще тикает
        const msLeft = trialExpiryDate - now;
        daysLeft = Math.ceil(msLeft / (1000 * 24 * 60 * 60));
        isBlocked = false;
      } else {
        // 3. Срок триала и подписки полностью истек — ЖЕСТКИЙ БЛОК!
        daysLeft = 0;
        isBlocked = true;
      }
    } else {
      // Защита: если девайс почему-то не привязался, не даем бесконечный триал, а просим оплату
      if (subscriptionExpiresAt && now < subscriptionExpiresAt) {
        const msLeft = subscriptionExpiresAt - now;
        daysLeft = Math.ceil(msLeft / (1000 * 24 * 60 * 60));
        isBlocked = false;
      } else {
        daysLeft = 0;
        isBlocked = true;
      }
    }

    // Дополнительная административная блокировка из панели /astaff
    if (user.is_verified === false || user.is_verified === 0 || user.is_verified === 'false') {
      daysLeft = 0;
      isBlocked = true;
    }
       
    res.json({ 
      ok: true, 
      user: {
        id: user.id,
        name: user.name,
        phone: user.phone,
        role: user.role,
        carMake: user.car_make,       
        plateNumber: user.plate_number, 
        daysLeft: daysLeft,
        isBlocked: isBlocked
      }
    });
  } catch (err) {
    console.error('Profile GET error:', err.message);
    res.json({ ok: false, error: 'Помилка авторизації: ' + err.message });
  }
});


app.put('/api/profile', async (req, res) => {
  try {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return res.json({ ok: false, error: 'Нет токена авторизации' });
    const token = authHeader.replace(/^Bearer\s+/, '').trim(); 
    const decoded = jwt.verify(token, JWT_SECRET);
    const { name, phone, carMake, plateNumber, carPhotoUrl } = req.body;
    
    await pool.query(
      'UPDATE users SET name=$1, phone=$2, car_make=$3, plate_number=$4, car_photo_url=$5 WHERE id=$6',
      [name, phone, carMake, plateNumber, carPhotoUrl || null, decoded.id]
    );
    res.json({ ok: true });
  } catch (err) {
    console.error('Profile PUT error:', err.message);
    res.json({ ok: false, error: 'Помилка сервера при оновленні даних' });
  }
});

// ==========================================
// 🗺️ БЛОК ПОЕЗДОК (АКТИВНЫЕ МАРШРУТЫ)
// ==========================================

// 🚀 ОПТИМІЗОВАНО ДЛЯ ТЕСТІВ: Перед створенням нового маршруту сервер повністю стирає старі рейси та ставки користувача!
app.post('/api/trips', async (req, res) => {
  try {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return res.json({ ok: false, error: 'Нет токена авторизации' });
    
    const token = authHeader.replace(/^Bearer\s+/, '').trim();
    const decoded = jwt.verify(token, JWT_SECRET);
    
    const checkUserStatus = await pool.query('SELECT is_verified FROM users WHERE id = \$1', [decoded.id]);
    if (checkUserStatus.rows.length === 0 || checkUserStatus.rows[0].is_verified === false) {
      return res.json({ ok: false, error: 'Доступ обмежено! Ваш аккаунт заблоковано адміністрацією.' });
    }
    
        // 🟢 НАЧАЛО БЛОКА ИСПРАВЛЕНИЯ ЧАСОВ ВЫЕЗДА В РОУТЕ POST /api/trips
    const { role, startLat, startLon, endLat, endLon, startAddress, endAddress } = req.body;
    
    const finalStartAddress = startAddress || "Точка на карті (Старт)";
    const finalEndAddress = endAddress || "Точка на карті (Фініш)";
    
    // 🟢 ИСПРАВЛЕНО: Читаем выбранное водителем время в любом регистре букв, ликвидируя принудительную перезапись на текущее время!
    const rawTime = req.body.departureTime || req.body.departure_time || req.body.time;
    const finalDepartureTime = rawTime ? new Date(rawTime).toISOString() : new Date().toISOString();
    // 🟢 КОНЕЦ БЛОКА ИСПРАВЛЕНИЯ ЧАСОВ ВЫЕЗДА


    // 🔥 КРИТИЧЕСКИЙ ФИКС: Перед записью нового рейса полностью зачищаем старые хвосты в Supabase!
    // Сначала удаляем все зависшие торги (ставки), привязанные к прошлым поездкам этого водителя/пассажира
    await pool.query('DELETE FROM ride_bids WHERE passenger_id = \$1 OR driver_id = \$1', [decoded.id]);
    
    // Затем полностью удаляем старый рейс из активной таблицы радара, чтобы очистить кэш на картах попутчиков
    await pool.query('DELETE FROM active_trips WHERE user_id = \$1', [decoded.id]);

    // Чистая запись нового актуального маршрута без риска раздвоения маркеров на карте пассажира!
    const result = await pool.query(
      `INSERT INTO active_trips (user_id, role, start_lat, start_lon, end_lat, end_lon, start_address, end_address, status, departure_time) 
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'searching', $9) 
       RETURNING id`,
      [decoded.id, role, startLat, startLon, endLat, endLon, finalStartAddress, finalEndAddress, finalDepartureTime]
    );
    
    res.json({ ok: true, tripId: result.rows[0].id });
  } catch (err) {
    console.error('Trip creation error:', err.message);
    res.json({ ok: false, error: 'Помилка сервера при створенні маршруту: ' + err.message });
  }
});


// 🟢 ИСПРАВЛЕНО: Коридорный радар BlaBlaCar. Ловит пассажиров по всему пути следования трассы!
app.get('/api/trips/drivers', async (req, res) => {
  try {
    const sLat = req.query.startLat || req.query.start_lat || req.query.sLat;
    const sLon = req.query.startLon || req.query.start_lon || req.query.sLon;
    const eLat = req.query.endLat || req.query.end_lat || req.query.eLat;
    const eLon = req.query.endLon || req.query.end_lon || req.query.eLon;

    if (!sLat || !sLon || !eLat || !eLon) {
        return res.json({ ok: false, error: 'Пропущені координати маршруту пасажира' });
    }

    const pStartLat = parseFloat(sLat);
    const pStartLon = parseFloat(sLon);
    const pEndLat = parseFloat(eLat);
    const pEndLon = parseFloat(eLon);

    const result = await pool.query(
      `SELECT t.id AS "tripId", t.user_id::int AS "driverId", 
              t.start_lat AS "startLat", t.start_lon AS "startLon", 
              t.end_lat AS "endLat", t.end_lon AS "endLon", 
              t.start_address AS "startAddress", t.end_address AS "endAddress", 
              t.departure_time AS "departureTime", 
              u.name, u.phone, u.car_make AS "carMake", u.plate_number AS "plateNumber" 
       FROM active_trips t 
       JOIN users u ON t.user_id = u.id 
       WHERE t.role = 'driver' 
         AND t.status = 'searching' 
         AND u.is_verified = true 
         -- 🚙 1. ЖЕСТКАЯ ПРОВЕРКА ФИНИША: Конечные точки водителя и пассажира совпадают (+/- ~2.5 км)
         AND t.end_lat BETWEEN $3 - 0.025 AND $3 + 0.025
         AND t.end_lon BETWEEN $4 - 0.03 AND $4 + 0.03
         -- 🚙 2. УМНЫЙ КОРИДОР: Пассажир находится внутри прямоугольника маршрута водителя (+ запас 2.5 км)
         AND $1 BETWEEN LEAST(t.start_lat, t.end_lat) - 0.025 AND GREATEST(t.start_lat, t.end_lat) + 0.025
         AND $2 BETWEEN LEAST(t.start_lon, t.end_lon) - 0.03 AND GREATEST(t.start_lon, t.end_lon) + 0.03
         -- ⏱️ 3. Время жизни рейса на радаре — 25 минут
         AND t.created_at >= NOW() - INTERVAL '25 minutes'
       ORDER BY t.id DESC`,
      [pStartLat, pStartLon, pEndLat, pEndLon]
    );

    res.json({ ok: true, drivers: result.rows });

  } catch (err) {
    console.error('Get drivers error:', err.message);
    res.json({ ok: false, error: 'Помилка сервера пошуку водіїв: ' + err.message });
  }
});





    // Внутренний маппинг formattedDrivers оставляем без изменений, он работает идеально!

// ==========================================
// 💰 БЛОК СТАВОК (ТОРГИ И ПУШ-СИСТЕМА ДЛЯ MVP)
// ==========================================
app.post('/api/bids', async (req, res) => {
try {
const authHeader = req.headers['authorization'];
if (!authHeader) return res.json({ ok: false, error: 'Нет токена авторизации' });
const token = authHeader.replace(/^Bearer\s+/, '').trim();
const decoded = jwt.verify(token, JWT_SECRET);
const { tripId, driverId, proposedPrice, passengerCount } = req.body;
// 🔥 ФИКС: Текст SQL-запроса теперь надежно обернут в обратные кавычки
    const checkAttempts = await pool.query(
      `SELECT COUNT(*)::int AS count FROM ride_bids WHERE trip_id = $1 AND passenger_id = $2 AND driver_id = $3`,
      [tripId, decoded.id, driverId]
    );


const currentAttempts = checkAttempts.rows[0].count;
const checkDriverStatus = await pool.query('SELECT is_verified FROM users WHERE id = $1', [driverId]);
if (checkDriverStatus.rows.length === 0 || !checkDriverStatus.rows[0].is_verified) {
return res.json({ ok: false, error: 'Доступ обмежено! Цей водій заблокований адміністрацією Diway.' });
}
if (currentAttempts >= 3) {
return res.json({ ok: false, error: 'Ви вичерпали ліміт ставок (макс. 3) для цього водія!' });
}
const nextAttemptNumber = currentAttempts + 1;
// 🔥 ФИКС: Текст SQL-запроса теперь надежно обернут в обратные кавычки
    const result = await pool.query(
      `INSERT INTO ride_bids (trip_id, passenger_id, driver_id, proposed_price, passenger_count, attempt_number, status) 
       VALUES ($1, $2, $3, $4, $5, $6, 'pending') RETURNING id`,
      [tripId, decoded.id, driverId, proposedPrice, passengerCount, nextAttemptNumber]
    );


res.json({ ok: true, bidId: result.rows[0].id, attempt: nextAttemptNumber });
} catch (err) {
console.error('Bid creation error:', err.message);
res.json({ ok: false, error: 'Помилка сервера при створенні ставки: ' + err.message });
}
});
app.get('/api/bids/driver/incoming', async (req, res) => {
try {
const authHeader = req.headers['authorization'];
if (!authHeader) return res.json({ ok: false, error: 'Немає токена авторизації' });
const token = authHeader.replace(/^Bearer\s+/, '').trim();
const decoded = jwt.verify(token, JWT_SECRET);
const { tripId } = req.query;
if (!tripId) return res.json({ ok: false, error: 'Пропущений tripId водія' });
    const result = await pool.query(
      `SELECT b.id AS "bidId", b.trip_id AS "passengerTripId", b.proposed_price AS "proposedPrice", b.passenger_count AS "passengerCount", u.name AS "passengerName", t.start_address AS "startAddress" 
       FROM ride_bids b JOIN users u ON b.passenger_id = u.id JOIN active_trips t ON b.trip_id = t.id 
       WHERE b.driver_id = $1 AND b.status = 'pending'`,
      [decoded.id]
    );

res.json({ ok: true, bids: result.rows });
} catch (err) {
console.error('Incoming bids error:', err.message);
res.json({ ok: false, error: 'Помилка сервера радара водія: ' + err.message });
}
});
app.post('/api/bids/respond', async (req, res) => {
try {
const { bidId, status } = req.body;
if (!bidId || !status) return res.json({ ok: false, error: 'Неповні дані запиту' });
await pool.query("UPDATE ride_bids SET status = $1 WHERE id = $2", [status, bidId]);
res.json({ ok: true });
} catch (err) {
console.error('Respond bid error:', err.message);
res.json({ ok: false, error: err.message });
}
});
app.get('/api/bids/status/passenger', async (req, res) => {
try {
const { tripId } = req.query;
if (!tripId) return res.json({ ok: false, error: 'Пропущений tripId' });
    const result = await pool.query(
      `SELECT b.status, u.phone AS "driverPhone" FROM ride_bids b JOIN users u ON b.driver_id = u.id WHERE b.trip_id = $1 ORDER BY b.id DESC LIMIT 1`,
      [tripId]
    );

if (result.rows.length === 0) {
return res.json({ ok: true, status: 'pending', driverPhone: null });
}
const topBid = result.rows[0];
res.json({
ok: true,
status: topBid.status,
driverPhone: topBid.status === "accepted" ? topBid.driverPhone : null
});
} catch (err) {
console.error('Status error:', err.message);
res.json({ ok: false, error: err.message });
}
});
// ==========================================
// 🖥️ БЛОК ВЕБ-ПАНЕЛИ АДМИНИСТРАТОРА
// ==========================================
// ==========================================
// 🖥️ БЛОК ВЕБ-ПАНЕЛИ АДМИНИСТРАТОРА (ВШИТ НАПРЯМУЮ)
// ==========================================
app.get('/astaff', (req, res) => {
  let html = '<!DOCTYPE html><html lang="uk"><head><meta charset="UTF-8">';
  html += '<title>Панель Admin Diway</title><style>';
  html += 'body{font-family:sans-serif;background-color:#F4F6F9;margin:0;padding:0;color:#212121;}';
  html += '.auth-container,.dashboard-container{max-width:500px;margin:40px auto;background:#FFFFFF;padding:40px;border-radius:24px;box-shadow:0 10px 30px rgba(0,0,0,0.05);}';
  html += '.dashboard-container{max-width:800px;margin:20px auto;display:none;}';
  html += 'h2{text-align:center;margin-bottom:24px;color:#0D47A1;}';
  html += '.form-group{margin-bottom:20px;}';
  html += 'label{display:block;margin-bottom:8px;font-weight:bold;font-size:14px;color:#757575;}';
  html += 'input{width:100%;height:54px;padding:0 16px;border:1.5px solid #E0E0E0;border-radius:12px;font-size:16px;box-sizing:border-box;}';
  html += 'button{width:100%;height:56px;background-color:#0D47A1;color:#FFFFFF;border:none;border-radius:12px;font-size:16px;font-weight:bold;cursor:pointer;}';
  html += '.driver-card{background:#FFFFFF;border:1.5px solid #E0E0E0;border-radius:16px;padding:20px;margin-bottom:16px;display:flex;justify-content:space-between;align-items:center;}';
  html += '.badge{display:inline-block;padding:4px 12px;background:#E3F2FD;color:#0D47A1;border-radius:8px;font-weight:bold;font-size:12px;}';
  html += '.btn-approve{background-color:#10B981;width:auto;padding:0 20px;height:44px;color:#fff;border:none;border-radius:8px;font-weight:bold;cursor:pointer;}';
  html += '.no-data{text-align:center;color:#757575;font-style:italic;margin-top:20px;}';
  html += '.admin-section{background:#F8F9FA;padding:20px;border-radius:16px;border:1.5px solid #E0E0E0;margin-bottom:24px;}';
  html += '</style></head><body>';
  html += '<div class="auth-container" id="authBlock"><h2>Вхід до Diway Admin</h2>';
  html += '<div class="form-group"><label>Номер телефону</label><input type="text" id="adminPhone" placeholder="+380..."></div>';
  html += '<div class="form-group"><label>Код безпеки (2FA)</label><input type="text" id="adminCode" placeholder="777999" maxlength="6" style="text-align:center;font-weight:bold;"></div>';
  html += '<button onclick="loginAdmin()">ПІДТВЕРДИТИ ВХІД</button></div>';
  


  html += '<div class="dashboard-container" id="dashboardBlock">';
  html += '<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:24px;">';
  html += '  <h2 style="margin:0;">Панель Адміністратора Diway</h2>';
  html += '  <a href="/tax-accounting" style="background-color:#10B981; color:#FFF; padding:10px 18px; border-radius:10px; text-decoration:none; font-weight:bold; font-size:14px;">📊 Податковий облік &rarr;</a>';
  html += '</div>';



  
    // 🔥 ДОБАВЛЕНО ТОЧЕЧНО: Окна живой статистики уникальных устройств
  html += '<div style="display:flex; gap:20px; margin-bottom:24px;">';
  html += '  <div style="flex:1; background:#0D47A1; color:#FFF; padding:20px; border-radius:16px; text-align:center; box-shadow:0 8px 20px rgba(13,71,161,0.05);">';
  html += '    <div style="font-size:14px; font-weight:bold; opacity:0.9;">📊 ВСЬОГО УНІКАЛЬНИХ ПРИСТРОЇВ</div>';
  html += '    <div id="statTotalUsers" style="font-size:36px; font-weight:bold; margin-top:8px;">0</div>';
  html += '  </div>';
  html += '  <div style="flex:1; background:#10B981; color:#FFF; padding:20px; border-radius:16px; text-align:center; box-shadow:0 8px 20px rgba(16,185,129,0.05);">';
  html += '    <div style="font-size:14px; font-weight:bold; opacity:0.9;">📈 НОВИХ ПРИСТРОЇВ (ЗА СЬОГОДНІ)</div>';
  html += '    <div id="statTodayUsers" style="font-size:36px; font-weight:bold; margin-top:8px;">0</div>';
  html += '  </div>';
  html += '</div>';

  html += '<div class="admin-section"><h3>🛠️ Ручне керування підписками </h3>';
  html += '<p style="font-size:13px; color:#666; margin-bottom:12px;">Введіть номер телефону смартфона, щоб нарахувати йому тестовий БЕЗЛІМІТ до 2050 року</p>';
  html += '<div style="display:flex; gap:10px; margin-bottom:10px;">';
  html += '<input type="text" id="targetUserPhone" placeholder="+380XXXXXXXXX" style="flex:1; height:48px;">';
  html += '<button onclick="grantManualSubscription()" style="width:200px; height:48px; background-color:#212121;">ВИДАТИ БЕЗЛІМІТ</button>';
  html += '</div></div>';

  html += '<h3>📋 Усі зареєстровані користувачі та керування доступом</h3>';
  
  // 🔥 ДОБАВЛЕНО ТОЧЕЧНО: Инпут для живого поиска по номеру телефона
  html += '<div class="admin-section" style="margin-bottom: 20px;">';
  html += '  <label style="margin-bottom: 8px; font-weight: bold; color: #757575;">🔍 Швидкий пошук за номером телефону</label>';
  html += '  <input type="text" id="searchPhoneInput" oninput="filterUsersByPhone()" placeholder=\'Введіть номер (наприклад, 380...)\' style="height: 48px;">';
  html += '</div>';

    // 🟢 ИСПРАВЛЕНО: Правильно закрытые теги возвращают списки водителей и пассажиров на экран!
  html += '<h3>👥 Пасажири</h3>';
  html += '<div id="passengersList" style="margin-bottom: 30px;"><div class="no-data">Завантаження пасажирів...</div></div>';
  
  html += '<h3>🚗 Водії</h3>';
  html += '<div id="driversList"><div class="no-data">Завантаження водіїв...</div></div>';
  
  html += '</div>'; // Закрываем главный .dashboard-container


  
  html += '<script>';
  html += 'let adminToken = "";';
  html += 'async function loginAdmin() {';
  html += '  const phone = document.getElementById("adminPhone").value.trim();';
  html += '  const code = document.getElementById("adminCode").value.trim();';
  html += '  if(!phone || !code) { alert("Заповніть всі поля!"); return; }';
  html += '  try {';
  html += '    const response = await fetch("/api/admin/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ phone, code }) });';
  html += '    const data = await response.json();';
  html += '    if (data.ok) { adminToken = data.token; document.getElementById("authBlock").style.display = "none"; document.getElementById("dashboardBlock").style.display = "block"; loadUnverifiedDrivers(); }';
  html += '    else { alert("Відмовлено: " + data.error); }';
  html += '  } catch (err) { alert("Помилка мережі при вході"); }';
  html += '}';
    // 🔥 ИСПРАВЛЕНО: Полный переход на шаблонные косые кавычки ` ` убирает любые конфликты экранирования!
  html += `async function loadUnverifiedDrivers() {
    try {
      const response = await fetch("/api/admin/unverified-drivers", { headers: { "Authorization": "Bearer " + adminToken } });
      const data = await response.json();
      // 🔥 ДОБАВЛЕНО ТОЧЕЧНО: Передача цифр из ответа сервера в HTML-окна
      if (data.stats) {
        document.getElementById("statTotalUsers").innerText = data.stats.totalDevices || 0;
        document.getElementById("statTodayUsers").innerText = data.stats.todayDevices || 0;
      }
      
      if (!data.ok) {
        document.getElementById("driversList").innerHTML = "<div class='no-data' style='color:#EF4444;'>Помилка сервера: " + data.error + "</div>";
        document.getElementById("passengersList").innerHTML = "<div class='no-data'>-</div>";
        return;
      }
      
            // ОТРИСОВКА ВОДИТЕЛЕЙ
      const listDiv = document.getElementById("driversList");
      listDiv.innerHTML = "";
      if (data.drivers && data.drivers.length > 0) {
        data.drivers.forEach(driver => {
          const card = document.createElement("div"); card.className = "driver-card";
          
          // 🟢 ВСТАВЛЕНО: Строгое определение активности водителя
          let isDriverActive = driver.isVerified === true || driver.isVerified === 'true' || driver.isVerified === 1;
          
          // 🟢 ВСТАВЛЕНО: Бейджи и кнопки теперь переключаются на основе переменной isDriverActive
          let statusBadge = isDriverActive ? "<span class='badge' style='background:#D1FAE5; color:#065F46;'>Активний</span>" : "<span class='badge' style='background:#FEE2E2; color:#991B1B;'>ЗАБЛОКОВАНИЙ</span>";
          let actionButton = isDriverActive ? "<button class='btn-approve' style='background-color:#EF4444;' onclick='toggleDriverBlock(" + driver.id + ", false)'>ЗАБЛОКУВАТИ</button>" : "<button class='btn-approve' style='background-color:#10B981;' onclick='toggleDriverBlock(" + driver.id + ", true)'>РОЗБЛОКУВАТИ</button>";
          
          card.innerHTML = "<div class='driver-info'><h3>" + driver.name + " " + statusBadge + "</h3><p>Тел: " + driver.phone + "</p><p><span class='badge'>" + (driver.carMake || "Авто") + " (" + (driver.plateNumber || "Б/Н") + ")</span></p></div><div class='actions'><div style='display:flex; gap:10px;'>" + actionButton + "</div></div>";
          listDiv.appendChild(card);
        });
      } else { listDiv.innerHTML = "<div class='no-data'>Водіїв не знайдено.</div>"; }
      
      // ОТРИСОВКА ПАССАЖИРОВ
      const passDiv = document.getElementById("passengersList");
      passDiv.innerHTML = "";
      if (data.passengers && data.passengers.length > 0) {
        data.passengers.forEach(pass => {
          const card = document.createElement("div"); card.className = "driver-card";
          
          // 🟢 ВСТАВЛЕНО: Строгое определение активности пассажира
          let isPassengerActive = pass.isVerified === true || pass.isVerified === 'true' || pass.isVerified === 1;
          
          // 🟢 ВСТАВЛЕНО: Бейджи и кнопки пассажиров на основе переменной isPassengerActive
          let statusBadge = isPassengerActive ? "<span class='badge' style='background:#D1FAE5; color:#065F46;'>Активний</span>" : "<span class='badge' style='background:#FEE2E2; color:#991B1B;'>ЗАБЛОКОВАНИЙ</span>";
          let actionButton = isPassengerActive ? "<button class='btn-approve' style='background-color:#EF4444;' onclick='toggleDriverBlock(" + pass.id + ", false)'>ЗАБЛОКУВАТИ</button>" : "<button class='btn-approve' style='background-color:#10B981;' onclick='toggleDriverBlock(" + pass.id + ", true)'>РОЗБЛОКУВАТИ</button>";
          
          card.innerHTML = "<div class='driver-info'><h3>" + pass.name + " " + statusBadge + "</h3><p>Тел: " + pass.phone + "</p></div><div class='actions'><div style='display:flex; gap:10px;'>" + actionButton + "</div></div>";
          passDiv.appendChild(card);
        });
      } else { passDiv.innerHTML = "<div class='no-data'>Пасажирів не знайдено.</div>"; }
      
    } catch (err) {

      document.getElementById("driversList").innerHTML = "<div class='no-data' style='color:#EF4444;'>Критична помилка: " + err.message + "</div>";
      document.getElementById("passengersList").innerHTML = "<div class='no-data'>-</div>";
    }
  };`;

  
  html += 'async function toggleDriverBlock(driverId, setActivate) {';
  html += '  let confirmAction = confirm(setActivate ? "Розблокувати цього водія?" : "🚨 Ви впевнені, що хочете ЗАБЛОКУВАТИ цього водія? Його радар буде вимкнено!");';
  html += '  if (!confirmAction) return;';
  html += '  try {';
  html += '    const response = await fetch("/api/admin/verify-driver", {';
  html += '      method: "POST",';
  html += '      headers: { "Content-Type": "application/json", "Authorization": "Bearer " + adminToken },';
  html += '      body: JSON.stringify({ driverId, activeStatus: setActivate })';
  html += '    });';
  html += '    const data = await response.json();';
  html += '    if (data.ok) { alert(setActivate ? "Водія успішно розблоковано!" : "🔴 Водія успішно заблоковано в Supabase!"); loadUnverifiedDrivers(); }';
  html += '    else { alert("Помилка: " + data.error); }';
  html += '  } catch (err) { alert("Помилка сервера"); }';
  html += '}';
  
  html += 'async function grantManualSubscription() {';
  html += '  const phone = document.getElementById("targetUserPhone").value.trim();';
  html += '  if(!phone) { alert("Введіть номер телефону!"); return; }';
  html += '  try {';
  html += '    const response = await fetch("/api/admin/manual-subscription", {';
  html += '      method: "POST",';
  html += '      headers: { "Content-Type": "application/json", "Authorization": "Bearer " + adminToken },';
  html += '      body: JSON.stringify({ phone })';
  html += '    });';
  html += '    const data = await response.json();';
  html += '    if(data.ok) { alert("🟢 Тестовий безліміт успішно активовано до 2050 року!"); document.getElementById("targetUserPhone").value = ""; }';
  html += '    else { alert("❌ Помилка: " + data.error); }';
  html += '  } catch(err) { alert("Помилка з\'єднання з сервером"); }';
  html += '}';

   // 🔥 ИСПРАВЛЕНО: Безопасный поиск по номерам телефонов, защищенный от конфликтов экранирования строк Node.js
  html += 'function filterUsersByPhone() {';
  html += '  var input = document.getElementById("searchPhoneInput");';
  html += '  if (!input) return;';
  html += '  var target = input.value.trim().toLowerCase();';
  html += '  var cards = document.getElementsByClassName("driver-card");';
  html += '  for (var i = 0; i < cards.length; i++) {';
  html += '    var card = cards[i];';
  // Ищем любой блок с текстом внутри карточки пользователя
  html += '    var cardText = card.innerText || card.textContent || "";';
  html += '    if (cardText.toLowerCase().indexOf(target) > -1) {';
  html += '      card.style.setProperty("display", "flex", "important");';
  html += '    } else {';
  html += '      card.style.setProperty("display", "none", "important");';
  html += '    }';
  html += '  }';
  html += '}';


  
  html += '</script></body></html>';
  res.send(html);
});

// 🚀 Адмін логін на сторінці — ІСПРАВЛЕНО ЧИТАННЯ ФЛАГА is_admin
// 🚀 Адмін логін на сторінці — ТОЧЕЧНОЕ ИСПРАВЛЕННОЕ ИЗВЛЕЧЕНИЕ ОБЪЕКТА ИЗ МАССИВА ROWS
app.post('/api/admin/login', async (req, res) => {
  try {
    const { phone, code } = req.body;
    if (!phone || !code) return res.json({ ok: false, error: 'Заповніть всі поля!' });
    if (code !== '777999') return res.json({ ok: false, error: 'Невірний 2FA код!' });
    
    const result = await pool.query('SELECT * FROM users WHERE phone = $1', [phone.trim()]);
    if (result.rows.length === 0) return res.json({ ok: false, error: 'Користувача не знайдено' });
    
    // 🔥 ТОЧЕЧНОЕ ИСПРАВЛЕНИЕ: Берем именно нулевой элемент массива rows!
    const user = result.rows[0];
    
    // 🔥 ТЕПЕРЬ СВОЙСТВО ЧИТАЕТСЯ ИДЕАЛЬНО
    if (!user.is_admin) {
      return res.json({ ok: false, error: 'У вас немає прав адміністратора!' });
    }

    const token = jwt.sign({ id: user.id, role: 'admin', isAdmin: true }, JWT_SECRET, { expiresIn: '2h' });
    res.json({ ok: true, token });
  } catch (err) { 
    console.error('Admin login error:', err.message);
    res.json({ ok: false, error: err.message }); 
  }
});
// 🚀 АДМІН: Отримання списків та точний підрахунок унікальних пристроїв по device_trials
app.get('/api/admin/unverified-drivers', async (req, res) => {
  try {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return res.json({ ok: false, error: 'Немає токена авторизації' });
    
    const parts = authHeader.split(' ');
    const token = parts.length > 1 ? parts[1] : parts[0];
    
    const decoded = jwt.verify(token, JWT_SECRET);
    if (!decoded.isAdmin) return res.json({ ok: false, error: 'Ви не адмін.' });
    
    // 🔥 ТОЧЕЧНЫЙ SQL-ПОДЛЕТ: Считаем общее число уникальных когда-либо зарегистрированных девайсов
    const totalQuery = await pool.query('SELECT COUNT(*)::int AS count FROM device_trials');
    const totalDevices = totalQuery.rows[0].count;

    // 🔥 ТОЧЕЧНЫЙ SQL-ПОДЛЕТ: Считаем пристрої, добавленные строго за текущие сутки (с 00:00 сегодняшнего дня)
    const todayQuery = await pool.query('SELECT COUNT(*)::int AS count FROM device_trials WHERE first_registered_at >= CURRENT_DATE');
    const todayDevices = todayQuery.rows[0].count;
    
    // Выборка списков водителей и пассажиров (оригинальная логика сохранена на 100%)
    const driversResult = await pool.query(`
      SELECT id, name, phone, car_make AS "carMake", plate_number AS "plateNumber", is_verified AS "isVerified"
      FROM users 
      WHERE role = 'Водій' 
      ORDER BY is_verified ASC, id DESC
    `);

    const passengersResult = await pool.query(`
      SELECT id, name, phone, is_verified AS "isVerified"
      FROM users 
      WHERE role = 'Пасажир' 
      ORDER BY is_verified ASC, id DESC
    `);

    // Отправляем данные, инжектируя объект stats с девайсами
    res.json({ 
      ok: true, 
      stats: {
        totalDevices: totalDevices,
        todayDevices: todayDevices
      },
      drivers: driversResult.rows,
      passengers: passengersResult.rows
    });
  } catch (err) { 
    console.error('Admin drivers fetch error:', err.message);
    res.json({ ok: false, error: 'Помилка безпеки токена або сервера СУБД: ' + err.message }); 
  }
});




// 🚀 АДМІН: Переключення статусу блокування водія/пасажира (True / False) — ФІКС СИНТАКСИСУ СУБД
app.post('/api/admin/verify-driver', async (req, res) => {
  try {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return res.json({ ok: false, error: 'Немає токена авторизації' });
    
    const parts = authHeader.split(' ');
    const token = parts.length > 1 ? parts[1] : parts[0];
    const decoded = jwt.verify(token, JWT_SECRET);
    if (!decoded.isAdmin) return res.json({ ok: false, error: 'Заборонено' });

    const { driverId, activeStatus } = req.body;
    
    // 🔥 ИСПРАВЛЕНО: Явно приводим activeStatus к булевому типу JavaScript (true/false) перед отправкой в Supabase
    const finalStatus = activeStatus === true || activeStatus === 'true';
    
    // 🔥 ИСПРАВЛЕНО: Запрос строго обновляет колонку is_verified, принудительно передавая булев флаг
    await pool.query(
      'UPDATE users SET is_verified = $1 WHERE id = $2', 
      [finalStatus, parseInt(driverId)]
    );
    
    res.json({ ok: true });
  } catch (err) { 
    console.error('Verify driver error:', err.message);
    res.json({ ok: false, error: err.message }); 
  }
});


// 🚀 АДМІН: Ручне нарахування безлімітного доступу тестовим смартфонам по номеру телефону
app.post('/api/admin/manual-subscription', async (req, res) => {
  try {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return res.json({ ok: false, error: 'Немає токена авторизації' });
    
    const parts = authHeader.split(' ');
    const token = parts[1];
    const decoded = jwt.verify(token, JWT_SECRET);

    // Перевіряємо права адміністратора
    if (!decoded.isAdmin) {
      return res.json({ ok: false, error: 'У вас немає прав доступу!' });
    }

    const { phone } = req.body;
    if (!phone) return res.json({ ok: false, error: 'Введіть номер телефону користувача!' });

    // Проверяем, существует ли пользователь с таким номером
    const checkUser = await pool.query('SELECT id FROM users WHERE phone = \$1', [phone.trim()]);
    if (checkUser.rows.length === 0) {
      return res.json({ ok: false, error: 'Користувача з таким номером телефону не знайдено!' });
    }

    // 🔥 НАЧИСЛЯЕМ БЕЗЛИМИТ: Принудительно сдвигаем подписку до 2050 года для тестов
    await pool.query(
      `UPDATE users 
       SET subscription_expires_at = '2050-01-01 00:00:00+00' 
       WHERE phone = $1`,
      [phone.trim()]
    );

    res.json({ ok: true });
  } catch (err) {
    console.error('Admin manual subscription error:', err.message);
    res.json({ ok: false, error: 'Помилка сервера: ' + err.message });
  }
});



// ==========================================
// 💳 БОЕВОЙ БЛОК ОПЛАТЫ MONOBANK (PLATA BY MONO)
// ==========================================
const crypto = require('crypto');
let cachedMonoPubKey = null;

async function getMonoPublicKey() {
  if (cachedMonoPubKey) return cachedMonoPubKey;
  const response = await fetch('https://api.monobank.ua/api/merchant/pubkey', {
    headers: { 'X-Token': process.env.MONO_TOKEN }
  });
  const data = await response.json();
  cachedMonoPubKey = Buffer.from(data.key, 'base64').toString('utf-8');
  return cachedMonoPubKey;
}

// 1. Создание реального инвойса на 150 грн (вызывается из Android-приложения)
app.post('/api/payment/create-invoice', async (req, res) => {
  try {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return res.json({ ok: false, error: 'Немає токена авторизації' });

    const parts = authHeader.split(' ');
    const token = parts.length > 1 ? parts[1] : parts[0];
    const decoded = jwt.verify(token, JWT_SECRET);

    const reference = `diway_${decoded.id}_${Date.now()}`;

    const monoResponse = await fetch('https://api.monobank.ua/api/merchant/invoice/create', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Token': process.env.MONO_TOKEN
      },
      body: JSON.stringify({
        amount: 15000, // 150.00 грн в копейках
        ccy: 980,      // UAH
        merchantPaymInfo: {
          reference: reference,
          destination: 'Оплата інформаційно-диспетчерських послуг сервісу DIWAY (сервісний абонемент на 30 днів)',
          basketOrder: [
            {
              name: 'Сервісний абонемент DIWAY (організація спільних поїздок, 30 днів)',
              qty: 1,
              sum: 15000,
              code: '63.11',
              unit: 'посл.'
            }
          ]
        },
        redirectUrl: 'https://diway.com.ua',
       webHookUrl: 'https://diway.com.ua/api/payment/webhook'
      })
    });

    const monoData = await monoResponse.json();

    if (!monoResponse.ok || !monoData.pageUrl) {
      console.error('Monobank create-invoice error:', monoData);
      return res.json({ ok: false, error: monoData.errText || 'Помилка створення платежу Monobank' });
    }

    // Возвращаем ссылку на оплату в Android-приложение (формат ответа сохранен на 100%)
    res.json({ ok: true, paymentUrl: monoData.pageUrl });
  } catch (err) {
    console.error('Invoice creation error:', err.message);
    res.json({ ok: false, error: 'Помилка платежу: ' + err.message });
  }
});

// 2. Боевой вебхук Monobank (принимает уведомление об оплате и продлевает подписку)
app.post('/api/payment/webhook', async (req, res) => {
  try {
    const xSignBase64 = req.headers['x-sign'];
    if (!xSignBase64 || !req.rawBody) {
      return res.status(400).send('Missing signature');
    }

    // Проверяем цифровую подпись ECDSA от Monobank
    const pubKey = await getMonoPublicKey();
    const verify = crypto.createVerify('SHA256');
    verify.update(req.rawBody);
    verify.end();

    const isValid = verify.verify(pubKey, Buffer.from(xSignBase64, 'base64'));
    if (!isValid) {
      console.error('❌ Невірний підпис вебхука Monobank!');
      return res.status(403).send('Invalid signature');
    }

    const { invoiceId, status, reference } = req.body;
    console.log(`💳 Вебхук Monobank: invoice=${invoiceId}, status=${status}, ref=${reference}`);

       if (status === 'success' && reference) {
      const userId = parseInt(reference.split('_')[1], 10);

      if (userId) {
        // 1. Продлеваем подписку на 30 дней
        await pool.query(
          `UPDATE users 
           SET subscription_expires_at = GREATEST(COALESCE(subscription_expires_at, NOW()), NOW()) + INTERVAL '30 days',
               is_verified = true 
           WHERE id = $1`,
          [userId]
        );

        // 2. Записываем платёж в таблицу payment_history
        await pool.query(
          `INSERT INTO payment_history (user_id, amount, invoice_id, status) 
           VALUES ($1, $2, $3, 'success') 
           ON CONFLICT (invoice_id) DO NOTHING`,
          [userId, 150.00, invoiceId]
        );

        console.log(`✅ Підписку DIWAY активовано та записано в payment_history для userId=${userId}`);
      }
    }


    return res.status(200).send('OK');
  } catch (err) {
    console.error('Webhook processing error:', err.message);
    return res.status(500).send('Server Error');
  }
});



// ==========================================
// 📩 БЛОК ОБРАТНОЙ СВЯЗИ (СЛУЖБА ПОДДЕРЖКИ САЙТА)
// ==========================================
app.post('/api/support', async (req, res) => {
  try {
    const { name, contact, message } = req.body;
    if (!name || !contact || !message) {
      return res.status(400).json({ success: false, error: 'Заповніть усі поля' });
    }

    await pool.query(
      'INSERT INTO support_tickets (name, contact, message) VALUES ($1, $2, $3)',
      [name.trim(), contact.trim(), message.trim()]
    );

    return res.json({ success: true });
  } catch (err) {
    console.error('Support route error:', err.message);
    return res.status(500).json({ success: false, error: err.message });
  }
});


// ==========================================
// 📊 БЛОК ПОДАТКОВОГО ОБЛІКУ ТА ФІНАНСОВОЇ ЗВІТНОСТІ
// ==========================================

app.get('/api/admin/tax-report', async (req, res) => {
  try {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return res.json({ ok: false, error: 'Немає токена' });
    
    const token = authHeader.split(' ')[1] || authHeader;
    const decoded = jwt.verify(token, JWT_SECRET);
    if (!decoded.isAdmin) return res.json({ ok: false, error: 'Доступ заборонено' });

    const { startDate, endDate } = req.query;
    let query = `
      SELECT p.id, p.invoice_id, p.amount AS amount_uah, p.created_at, u.name, u.phone 
      FROM payment_history p 
      LEFT JOIN users u ON p.user_id = u.id 
      WHERE p.status = 'success'
    `;
    const params = [];

    if (startDate && endDate) {
      query += ` AND p.created_at >= $1::date AND p.created_at < ($2::date + INTERVAL '1 day')`;
      params.push(startDate, endDate);
    }

    query += ` ORDER BY p.created_at DESC`;
    const result = await pool.query(query, params);

    const totalRevenue = result.rows.reduce((sum, row) => sum + parseFloat(row.amount_uah || 0), 0);

    res.json({
      ok: true,
      totalCount: result.rows.length,
      totalRevenue: totalRevenue,
      payments: result.rows
    });
  } catch (err) {
    res.json({ ok: false, error: err.message });
  }
});


app.get('/tax-accounting', (req, res) => {
  const html = `<!DOCTYPE html>
<html lang="uk">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Податковий облік ФОП — DIWAY</title>
  <link rel="icon" type="image/png" href="/favicon.png">
 <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-[#0B0F19] text-slate-200 antialiased p-4 md:p-8">

  <div id="authBlock" class="max-w-md mx-auto mt-16 bg-slate-900/80 p-8 rounded-2xl border border-slate-800 shadow-2xl">
    <h2 class="text-2xl font-bold text-white text-center mb-6">Податковий кабінет DIWAY</h2>
    <div class="mb-4">
      <label class="block text-xs text-slate-400 mb-2 uppercase">Телефон адміністратора</label>
      <input type="text" id="adminPhone" placeholder="+380..." class="w-full h-12 px-4 rounded-xl bg-slate-800 border border-slate-700 text-white">
    </div>
    <div class="mb-6">
      <label class="block text-xs text-slate-400 mb-2 uppercase">2FA Код</label>
      <input type="password" id="adminCode" placeholder="777999" maxlength="6" class="w-full h-12 px-4 rounded-xl bg-slate-800 border border-slate-700 text-white text-center tracking-widest font-bold">
    </div>
    <button onclick="loginTax()" class="w-full h-12 bg-blue-600 hover:bg-blue-500 text-white font-bold rounded-xl transition">УВІЙТИ В ОБЛІК</button>
  </div>

  <div id="taxDashboard" class="max-w-5xl mx-auto hidden">
    <div class="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 mb-8 border-b border-slate-800 pb-6">
      <div>
        <h1 class="text-3xl font-extrabold text-white">Книга обліку доходів та податків</h1>
        <p class="text-slate-400 text-sm mt-1">Автоматичний розрахунок по зарахуваннях plata by mono</p>
      </div>
      <a href="/astaff" class="text-sm text-blue-400 hover:underline">&larr; Повернутися в Admin-панель</a>
    </div>

    <div class="grid md:grid-cols-4 gap-4 bg-slate-900/60 p-6 rounded-2xl border border-slate-800 mb-8">
      <div>
        <label class="block text-xs text-slate-400 mb-1">Початок періоду</label>
        <input type="date" id="startDate" class="w-full h-11 px-3 rounded-lg bg-slate-800 border border-slate-700 text-white text-sm">
      </div>
      <div>
        <label class="block text-xs text-slate-400 mb-1">Кінець періоду</label>
        <input type="date" id="endDate" class="w-full h-11 px-3 rounded-lg bg-slate-800 border border-slate-700 text-white text-sm">
      </div>
      <div>
        <label class="block text-xs text-slate-400 mb-1">Система оподаткування</label>
        <select id="fopGroup" onchange="recalculateTaxes()" class="w-full h-11 px-3 rounded-lg bg-slate-800 border border-slate-700 text-white text-sm">
          <option value="3">ФОП 3 група (5% ЄП + 1% ВЗ)</option>
          <option value="2">ФОП 2 група (фіксована ставка)</option>
        </select>
      </div>
      <div class="flex items-end">
        <button onclick="loadTaxReport()" class="w-full h-11 bg-indigo-600 hover:bg-indigo-500 text-white font-bold rounded-lg transition text-sm">СФОРМУВАТИ ЗВІТ</button>
      </div>
    </div>

    <div class="grid sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-8">
      <div class="bg-slate-900/80 p-5 rounded-2xl border border-slate-800">
        <div class="text-xs text-slate-400 uppercase font-semibold">Валовий дохід (Оборот)</div>
        <div id="valGross" class="text-3xl font-black text-white mt-2">0.00 ₴</div>
        <div id="valCount" class="text-xs text-blue-400 mt-1">0 транзакцій</div>
      </div>

      <div class="bg-slate-900/80 p-5 rounded-2xl border border-slate-800">
        <div class="text-xs text-slate-400 uppercase font-semibold">Комісія еквайрингу (1.3%)</div>
        <div id="valMonoFee" class="text-3xl font-black text-amber-400 mt-2">0.00 ₴</div>
        <div class="text-xs text-slate-500 mt-1">На рахунок надійде: <span id="valNetBank" class="text-slate-300">0 ₴</span></div>
      </div>

      <div class="bg-slate-900/80 p-5 rounded-2xl border border-slate-800">
        <div class="text-xs text-slate-400 uppercase font-semibold">Єдиний податок (ЄП)</div>
        <div id="valSingleTax" class="text-3xl font-black text-rose-400 mt-2">0.00 ₴</div>
        <div id="valSingleTaxDesc" class="text-xs text-slate-500 mt-1">5% від валового доходу</div>
      </div>

      <div class="bg-slate-900/80 p-5 rounded-2xl border border-slate-800">
        <div class="text-xs text-slate-400 uppercase font-semibold">Військовий збір (ВЗ)</div>
        <div id="valMilitaryTax" class="text-3xl font-black text-rose-400 mt-2">0.00 ₴</div>
        <div id="valMilitaryTaxDesc" class="text-xs text-slate-500 mt-1">1% від валового доходу</div>
      </div>
    </div>

    <div class="flex flex-col sm:flex-row justify-between items-center bg-gradient-to-r from-blue-900/40 to-indigo-900/40 p-6 rounded-2xl border border-blue-500/20 mb-8 gap-4">
      <div>
        <span class="text-sm text-slate-300">Чистий залишок після податків та комісії банку (без ЄСВ):</span>
        <div id="valCleanProfit" class="text-3xl font-black text-emerald-400 mt-1">0.00 ₴</div>
      </div>
      <button onclick="exportCSV()" class="bg-emerald-600 hover:bg-emerald-500 text-white font-bold py-3 px-6 rounded-xl text-sm transition">
        📥 Завантажити реєстр (.CSV для Excel)
      </button>
    </div>

    <div class="bg-slate-900/60 rounded-2xl border border-slate-800 overflow-hidden">
      <div class="p-4 border-b border-slate-800 font-bold text-white">Деталізація зарахувань</div>
      <div class="overflow-x-auto">
        <table class="w-full text-left text-sm">
          <thead class="bg-slate-800/50 text-slate-400 text-xs uppercase">
            <tr>
              <th class="p-4">Дата та час</th>
              <th class="p-4">ID Інвойсу (Mono)</th>
              <th class="p-4">Користувач</th>
              <th class="p-4 text-right">Сума (Валовий дохід)</th>
            </tr>
          </thead>
          <tbody id="paymentsTableBody" class="divide-y divide-slate-800 text-slate-300">
            <tr><td colspan="4" class="p-6 text-center text-slate-500">Завантаження даних...</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <script>
    let taxToken = "";
    let currentPayments = [];
    let currentGross = 0;

    const now = new Date();
    document.getElementById('startDate').value = new Date(now.getFullYear(), now.getMonth(), 1).toISOString().split('T')[0];
    document.getElementById('endDate').value = now.toISOString().split('T')[0];

    async function loginTax() {
      const phone = document.getElementById('adminPhone').value.trim();
      const code = document.getElementById('adminCode').value.trim();
      const res = await fetch('/api/admin/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ phone, code })
      });
      const data = await res.json();
      if (data.ok) {
        taxToken = data.token;
        document.getElementById('authBlock').classList.add('hidden');
        document.getElementById('taxDashboard').classList.remove('hidden');
        loadTaxReport();
      } else {
        alert(data.error || 'Помилка входу');
      }
    }

    async function loadTaxReport() {
      const start = document.getElementById('startDate').value;
      const end = document.getElementById('endDate').value;
      const res = await fetch('/api/admin/tax-report?startDate=' + start + '&endDate=' + end, {
        headers: { 'Authorization': 'Bearer ' + taxToken }
      });
      const data = await res.json();
      if (!data.ok) return alert(data.error);

      currentPayments = data.payments;
      currentGross = data.totalRevenue;
      document.getElementById('valCount').innerText = data.totalCount + ' успішних оплат';

      const tbody = document.getElementById('paymentsTableBody');
      if (currentPayments.length === 0) {
        tbody.innerHTML = '<tr><td colspan="4" class="p-6 text-center text-slate-500">За обраний період платежів не знайдено.</td></tr>';
      } else {
        tbody.innerHTML = currentPayments.map(function(p) {
          return '<tr class="hover:bg-slate-800/30">' +
            '<td class="p-4">' + new Date(p.created_at).toLocaleString('uk-UA') + '</td>' +
            '<td class="p-4 font-mono text-xs text-slate-400">' + (p.invoice_id || '-') + '</td>' +
            '<td class="p-4">' + (p.name || 'Видалений') + ' (' + (p.phone || '-') + ')</td>' +
            '<td class="p-4 text-right font-bold text-emerald-400">' + parseFloat(p.amount_uah).toFixed(2) + ' ₴</td>' +
          '</tr>';
        }).join('');
      }
      recalculateTaxes();
    }

    function recalculateTaxes() {
      const group = document.getElementById('fopGroup').value;
      const monoFee = currentGross * 0.013;
      const netBank = currentGross - monoFee;

      let singleTax = 0;
      let militaryTax = 0;

      if (group === '3') {
        singleTax = currentGross * 0.05;
        militaryTax = currentGross * 0.01;
        document.getElementById('valSingleTaxDesc').innerText = '5% від валового доходу';
        document.getElementById('valMilitaryTaxDesc').innerText = '1% від валового доходу';
      } else {
        singleTax = 1729.40;
        militaryTax = 864.70;
        document.getElementById('valSingleTaxDesc').innerText = 'Фіксована ставка (20% МЗП / міс)';
        document.getElementById('valMilitaryTaxDesc').innerText = 'Фіксована ставка (10% МЗП / міс)';
      }

      const cleanProfit = netBank - singleTax - militaryTax;

      document.getElementById('valGross').innerText = currentGross.toFixed(2) + ' ₴';
      document.getElementById('valMonoFee').innerText = '-' + monoFee.toFixed(2) + ' ₴';
      document.getElementById('valNetBank').innerText = netBank.toFixed(2) + ' ₴';
      document.getElementById('valSingleTax').innerText = singleTax.toFixed(2) + ' ₴';

document.getElementById('valMilitaryTax').innerText = militaryTax.toFixed(2) + ' ₴';
document.getElementById('valCleanProfit').innerText = cleanProfit.toFixed(2) + ' ₴';
}


    function exportCSV() {
      if (currentPayments.length === 0) return alert('Немає даних для експорту');
      const nl = String.fromCharCode(10);
      let csv = '\\uFEFFДата;ID Інвойсу;Клієнт;Телефон;Сума (грн)' + nl;
      currentPayments.forEach(function(p) {
        csv += new Date(p.created_at).toLocaleString('uk-UA') + ';' + (p.invoice_id || '') + ';' + (p.name || '') + ';' + (p.phone || '') + ';' + p.amount_uah + nl;
      });
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = 'diway_tax_report_' + document.getElementById('startDate').value + '.csv';
      link.click();
    }
  <\/script>
</body>
</html>`;
  res.send(html);
});






// ==========================================
// 🟢 ДОБАВЛЕНО: ПУЛЕНЕПРОБИВАЕМОЕ РУЧНОЕ СНЯТИЕ МАРШРУТА ВОДИТЕЛЕМ/ПАССАЖИРОМ
// ==========================================
app.delete('/api/trips/my-active', async (req, res) => {
  try {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return res.json({ ok: false, error: 'Немає токена авторизації' });
    
    const token = authHeader.replace(/^Bearer\s+/, '').trim();
    const decoded = jwt.verify(token, JWT_SECRET);

    // 1. Сначала каскадно удаляем связанные торги из ride_bids, чтобы не заблокировать внешний ключ
    await pool.query('DELETE FROM ride_bids WHERE passenger_id = $1 OR driver_id = $1', [decoded.id]);
    
    // 2. Затем намертво стираем сам рейс из active_trips
    await pool.query('DELETE FROM active_trips WHERE user_id = $1', [decoded.id]);
    
    res.json({ ok: true });
  } catch (err) {
    console.error('Delete active trip error:', err.message);
    res.json({ ok: true, warned: 'Рейс вже був зачищений або відсутній: ' + err.message });
  }
});

// ==========================================
// 🟢 ДОБАВЛЕНО: ПОЛНОЕ УДАЛЕНИЕ АККАУНТА ПОЛЬЗОВАТЕЛЯ (ТРЕБОВАНИЕ GOOGLE PLAY)
// ==========================================
app.delete('/api/profile/delete-account', async (req, res) => {
  try {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return res.json({ ok: false, error: 'Немає токена авторизації' });
    
    const token = authHeader.replace(/^Bearer\s+/, '').trim();
    const decoded = jwt.verify(token, JWT_SECRET);
    
    // Каскадно вычищаем все данные о пользователе перед удалением самого профиля
    await pool.query('DELETE FROM ride_bids WHERE passenger_id = $1 OR driver_id = $1', [decoded.id]);
    await pool.query('DELETE FROM active_trips WHERE user_id = $1', [decoded.id]);
    await pool.query('DELETE FROM users WHERE id = $1', [decoded.id]);
    
    res.json({ ok: true });
  } catch (err) {
    console.error('Delete account error:', err.message);
    res.json({ ok: false, error: 'Помилка сервера при видаленні аккаунта: ' + err.message });
  }
});



// ==========================================
// 🧹 БЛОК АВТОМАТИЧЕСКОЙ ОЧИСТКИ ТАБЛИЦЫ РЕЙСОВ
// ==========================================
setInterval(async () => {
  try {
    await pool.query("DELETE FROM active_trips WHERE created_at < TIMEZONE('Europe/Kiev', NOW()) - INTERVAL '5 hours'");
    console.log("🧹 [Diway CleanUp]: Старі поїздки успішно видалені з бази Supabase.");
  } catch (err) { 
    console.error("❌ [Diway CleanUp Error]:", err.message); 
  }
}, 1000 * 60 * 60);



// ==========================================
// 🚀 ОДНОКРАТНЫЙ ПУЛЕНЕПРОБИВАЕМЫЙ ЗАПУСК СЕРВЕРА
// ==========================================
// 🟢 ИСПРАВЛЕНО: Объявление константы server поднято наверх! Сначала создаем сервер, затем вешаем на него слушатель ошибок!
const server = app.listen(PORT, () => {
  console.log(`🚀 Server is running smoothly on port ${PORT}`);
});

// Пуленепробиваемый перехватчик системной ошибки EADDRINUSE
server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.log(`⚠️ Порт ${PORT} тимчасово заблокований системою Render. Перемикаємось на динамічний запуск...`);
    setTimeout(() => {
      try {
        server.listen(0); // Автоматически занимает первый свободный порт в операционной системе
      } catch (subErr) {
        console.error("Критична помилка автопідбору порту:", subErr.message);
      }
    }, 3000);
  } else {
    console.error("Інша системна помилка сервера:", err.message);
  }
});


