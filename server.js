// اگر production نبود، فایل env باز میشه
if (process.env.NODE_ENV !== 'production') {
  require('dotenv').config()
}

// ایمپورت express
const express = require('express')

// ساخت express
const app = express()

// برای رمز موقع ثبت نام کردن
const bcrypt = require('bcrypt')

// برای رمز
const passport = require('passport')

// برای نمایش خطا و موفق ها
const flash = require('express-flash')

// برای مدیریت session ها
const session = require('express-session')

// پشتیبانی از متد های پاک کردن در فرم
const methodOverride = require('method-override')

// ایمپورت تنظیمات رمز از فایل جداگانه
const initializePassport = require('./passport-config')

// راه‌اندازی پسورد و توابع پیدا کردن کاربر
initializePassport(
  passport,
  // پیدا کردن کاربر با ایمیل
  email => users.find(user => user.email === email),
  // پیدا کردن کاربر با ایدی
  id => users.find(user => user.id === id)
)

// ارایه برای ذخیره کاربران
const users = []

app.set('view-engine', 'ejs')

app.use(express.urlencoded({ extended: false }))

// فعال‌سازی flash message ها
app.use(flash())

// تنظیم session
app.use(session({
  // کلید رمزنگاری session
  secret: process.env.SESSION_SECRET,
  // جلوگیری از ذخیره دوباره session 
  resave: false,
  // جلوگیری از خالی بودنش
  saveUninitialized: false
}))

// مقداردهی اولیه پسورد
app.use(passport.initialize())

// فعال‌سازی sessin در پسورد
app.use(passport.session())

// _method: فعال‌سازی method override
app.use(methodOverride('_method'))

// صفحه اصلی ( برای کاربران لاگین‌شده )
app.get('/', checkAuthenticated, (req, res) => {
  // ارسال نام کاربر به قالب
  res.render('index.ejs', { name: req.user.name })
})

// صفحه لاگین ( برای کاربران لاگین‌نشده )
app.get('/login', checkNotAuthenticated, (req, res) => {
  res.render('login.ejs')
})

// پردازش فرم لاگین
app.post('/login', checkNotAuthenticated, passport.authenticate('local', {
  // در صورت موفق بودن
  successRedirect: '/',
  // در صورت خطا
  failureRedirect: '/login',
  // نمایش پیام خطا
  failureFlash: true
}))

// صفحه ثبت‌نام
app.get('/register', checkNotAuthenticated, (req, res) => {
  res.render('register.ejs')
})

// پردازش فرم ثبت‌نام
app.post('/register', checkNotAuthenticated, async (req, res) => {
  try {
    // هش کردن پسورد کاربر
    const hashedPassword = await bcrypt.hash(req.body.password, 10)

    // خخیره کاربران جدید در ارایه users
    users.push({
      id: Date.now().toString(),
      name: req.body.name,
      email: req.body.email,
      password: hashedPassword
    })

    // بعد از ثبت‌نام موفق میره به صفحه لاگین
    res.redirect('/login')
  } catch {
    // در صورت خطا میره به صفحه ثبت‌نام
    res.redirect('/register')
  }
})

// خروج از حساب کاربری
app.delete('/logout', (req, res, next) => {
  // متد logout از passport
  req.logOut(function(err) {
    if (err) {
      // اگر خطایی بود به middleware بعدی بره
      return next(err)
    }
    // بعد از خروج موفق بره به لاگین
    res.redirect('/login')
  })
})

// middleware بررسی لاگین بودن کاربر
function checkAuthenticated(req, res, next) {
  if (req.isAuthenticated()) {
    // اگر لاگین بود ادامه بده
    return next()
  }

  // اگر لاگین نبود، برگرده به لاگین
  res.redirect('/login')
}

// middleware بررسی لاگین نبودن کاربر
function checkNotAuthenticated(req, res, next) {
  if (req.isAuthenticated()) {
    // اگر لاگین بود نذار دوباره بره لاگین
    return res.redirect('/')
  }
  next()
}

// برای نمایش
app.listen(3000)