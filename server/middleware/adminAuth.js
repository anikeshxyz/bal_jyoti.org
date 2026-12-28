const getAllowedAdminEmail = () =>
    (process.env.ADMIN_ALLOWED_EMAIL || 'anikeshraj001@gmail.com').trim().toLowerCase();

export const protect = (req, res, next) => {
    const allowedEmail = getAllowedAdminEmail();
    const sessionEmail = req.session?.admin?.email?.trim().toLowerCase();

    if (req.session && req.session.admin && sessionEmail === allowedEmail) {
        return next();
    }

    if (req.session && req.session.admin && sessionEmail !== allowedEmail) {
        delete req.session.admin;
    }

    return res.redirect('/admin/login');
};
