package com.filesharing;

import java.io.IOException;
import jakarta.servlet.*;
import jakarta.servlet.annotation.WebFilter;
import jakarta.servlet.http.*;

/** Blocks every protected page unless the user is logged in. */
@WebFilter({"/dashboard", "/upload", "/download", "/open", "/requestRenewal", "/decide"})
public class AuthFilter implements Filter {
    public void doFilter(ServletRequest rq, ServletResponse rs, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) rq;
        HttpServletResponse resp = (HttpServletResponse) rs;
        HttpSession s = req.getSession(false);
        if (s == null || s.getAttribute("userId") == null) {
            resp.sendRedirect(req.getContextPath() + "/index.html");
            return;
        }
        chain.doFilter(rq, rs);
    }
}
