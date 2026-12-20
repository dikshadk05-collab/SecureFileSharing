package com.filesharing;

import java.io.IOException;
import java.sql.*;
import java.util.UUID;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/login")
public class LoginServlet extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        String email = Util.param(req, "email").toLowerCase();
        String password = req.getParameter("password") == null ? "" : req.getParameter("password");

        try (Connection c = DBUtil.getConnection();
             PreparedStatement ps = c.prepareStatement(
                     "SELECT user_id, name, password_hash, status FROM users WHERE email=?")) {
            ps.setString(1, email);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next() && "ACTIVE".equals(rs.getString("status"))
                        && PasswordUtil.verify(password, rs.getString("password_hash"))) {
                    int userId = rs.getInt("user_id");
                    HttpSession old = req.getSession(false);
                    if (old != null) old.invalidate();              // new session on every login
                    HttpSession s = req.getSession(true);
                    s.setAttribute("userId", userId);
                    s.setAttribute("userName", rs.getString("name"));
                    s.setAttribute("csrf", UUID.randomUUID().toString());
                    s.setMaxInactiveInterval(30 * 60);
                    Util.log(c, userId, null, "LOGIN", req.getRemoteAddr());
                    resp.sendRedirect("dashboard");
                } else {
                    Util.log(c, null, null, "LOGIN_FAILED", req.getRemoteAddr());
                    resp.sendRedirect("index.html?error=1");
                }
            }
        } catch (SQLException e) {
            throw new ServletException(e);
        }
    }
}
