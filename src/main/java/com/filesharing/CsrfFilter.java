package com.filesharing;

import java.io.IOException;
import jakarta.servlet.*;
import jakarta.servlet.annotation.WebFilter;
import jakarta.servlet.http.*;

/** Rejects POST requests that don't carry the token stored in the user's session. */
@WebFilter({"/upload", "/open", "/requestRenewal", "/decide"})
public class CsrfFilter implements Filter {
    public void doFilter(ServletRequest rq, ServletResponse rs, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) rq;
        HttpServletResponse resp = (HttpServletResponse) rs;
        if ("POST".equalsIgnoreCase(req.getMethod())) {
            HttpSession s = req.getSession(false);
            String expected = s == null ? null : (String) s.getAttribute("csrf");
            if (expected == null || !expected.equals(req.getParameter("csrf"))) {
                resp.sendError(403, "Invalid or missing security token");
                return;
            }
        }
        chain.doFilter(rq, rs);
    }
}
