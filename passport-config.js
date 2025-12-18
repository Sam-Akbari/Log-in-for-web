const LocalStrategy = require('passport-local').Strategy

// برای مقایسه پسورد ها
const bcrypt = require('bcrypt')

// این تابع برای راه‌اندازی پسورد استفاده می‌شود
// passport: اصلی
// getUserByEmail: کاربر با آن ایمیل پیدا میکند
// getUserById: کاربر با آن ایدی پیدا میکند
function initialize(passport, getUserByEmail, getUserById) {

  // احراز هویت کاربر
  // ایمیل و پسورد از فرم لاگین می‌آیند
  // done برای اعلام نتیجه به رمز استفاده می‌شود
  const authenticateUser = async (email, password, done) => {

    // پیدا کردن کاربر با ایمیل
    const user = getUserByEmail(email)

    // اگر کاربری با این ایمیل وجود نداشت
    if (user == null) {
      // ناموفق بودن
      return done(null, false, { message: 'No user with that email' })
    }

    try {
      // مقایسه رمز با رمز های ذخیره شده
      if (await bcrypt.compare(password, user.password)) {
        // اگر رمز رو درست زده بود کاربر لاگین می‌شود
        return done(null, user)
      } else {
        // اگر رمز اشتباه زده بود
        return done(null, false, { message: 'Password incorrect' })
      }
    } catch (e) {
      // اگر خطای سیستمی بود
      return done(e)
    }
  }

  // معرفی Strategy به passport
  // usernameField: میگه که به جای اسم از ایمیل استفاده بشه
  passport.use(new LocalStrategy({ usernameField: 'email' }, authenticateUser))

  // ذخیره ایدی کاربر داخل session
  passport.serializeUser((user, done) => done(null, user.id))

  // گرفتن اطلاعات ایدی کاربر از session
  passport.deserializeUser((id, done) => {
    return done(null, getUserById(id))
  })
}

// برای استفاده در فایل های دیگه از این خروجی میگیره initialize
module.exports = initialize