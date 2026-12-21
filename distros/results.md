# Distribution test results

Updated 2026-12-21 14:49 UTC, commit `575ea50`, [test run](https://github.com/kwl3434/scve/actions/runs/50821101005).

| Release | nginx | Apache | OpenSSL | curl | Java | Node.js |
|---|---|---|---|---|---|---|
| Debian 12 | ✓ 1.22.1-9+deb12u9 → 1.22.1-9+deb12u12 | ✓ 2.4.68-1~deb12u1 → 2.4.72-1~deb12u1 | ✓ 3.0.17-1~deb12u2 → 3.0.22-1~deb12u2 | ✓ 7.88.1-10+deb12u5 → 7.88.1-10+deb12u15 | ✓ 17.0.19+10-1~deb12u2 → 17.0.21.1+2-1~deb12u1 | ✓ 18.20.4+dfsg-1~deb12u2 → 18.20.4+dfsg-1~deb12u3 |
| Debian 13 | ✓ 1.26.3-3+deb13u10 → 1.26.3-3+deb13u12 | ✓ 2.4.71-1~deb13u1 → 2.4.72-1~deb13u1 | ✓ 3.5.9-1~deb13u1 → 3.5.10-1~deb13u1 | – only curl 8.14.1-2+deb13u7 | ✓ 21.0.13+9-1~deb13u2 → 21.0.13.1+2-1~deb13u1 | – only nodejs 20.19.2+dfsg-1+deb13u3 |
| Ubuntu 22.04 | ✓ 1.18.0-6ubuntu14 → 1.18.0-6ubuntu14.25 | ✓ 2.4.52-1ubuntu4 → 2.4.52-1ubuntu4.29 | ✓ 3.0.2-0ubuntu1 → 3.0.2-0ubuntu1.31 | ✓ 7.81.0-1 → 7.81.0-1ubuntu1.32 | – only openjdk-21-jre-headless 21.0.13.1+2-1~22.04.1 | ✓ 12.22.9~dfsg-1ubuntu3 → 12.22.9~dfsg-1ubuntu3.6 |
| Ubuntu 24.04 | ✓ 1.24.0-2ubuntu7 → 1.24.0-2ubuntu7.23 | ✓ 2.4.58-1ubuntu8 → 2.4.58-1ubuntu8.21 | ✓ 3.0.13-0ubuntu3 → 3.0.13-0ubuntu3.18 | ✓ 8.5.0-2ubuntu10 → 8.5.0-2ubuntu10.17 | ✓ 21.0.3+9-1ubuntu1 → 21.0.13.1+2-1~24.04.1 | – only nodejs 18.19.1+dfsg-6ubuntu5 |
| Ubuntu 26.04 | ✓ 1.28.3-2ubuntu1 → 1.28.3-2ubuntu1.16 | ✓ 2.4.66-2ubuntu2 → 2.4.66-2ubuntu2.10 | ✓ 3.5.5-1ubuntu3 → 3.5.5-1ubuntu3.8 | ✓ 8.18.0-1ubuntu2 → 8.18.0-1ubuntu2.9 | ✓ 21.0.11~8ea-1 → 21.0.13.1+2-1~26.04.1 | – only nodejs 22.22.1+dfsg+~cs22.19.15-1ubuntu1 |
| AlmaLinux 8 | ✓ 1:1.14.1-9.module_el8.3.0+2165+af250afe.alma → 1:1.14.1-9.module_el8.10.0+4171+d7eec01b.alma.1 | ✓ 0:2.4.37-64.module_el8.10.0+3761+75f8c656 → 0:2.4.37-65.module_el8.10.0+4409+62f892d0.14 | ✓ 1:1.1.1k-12.el8_9 → 1:1.1.1k-19.el8_10 | ✓ 0:7.61.1-34.el8 → 0:7.61.1-34.el8_10.21 | ✓ 1:21.0.3.0.9-1.el8.alma.1 → 1:21.0.13.1.2-1.1.el8 | ✓ 1:26.12.1-1.module_el8.10.0+4394+94ef1078 → 1:26.13.1-1.module_el8.10.0+4401+d0946b35 |
| AlmaLinux 9 | ✓ 2:1.20.1-32.el9_9.1.alma.2 → 2:1.20.1-32.el9_9.2.alma.2 | ✓ 0:2.4.62-13.el9_8.9 → 0:2.4.62-13.el9_9.10 | ✓ 1:3.5.9-1.el9_9 → 1:3.5.10-1.el9_9 | ✓ 0:7.76.1-43.el9 → 0:7.76.1-44.el9_9.1 | ✓ 1:21.0.13.0.9-1.2.el9.alma.1 → 1:21.0.13.1.2-1.2.el9.alma.1 | ✓ 1:26.8.2-1.module_el9.9.0+341+2184cc7b → 1:26.13.1-1.module_el9.9.0+376+d00310a3 |
| AlmaLinux 10 | ✓ 2:1.26.3-16.el10_3.1.alma.1 → 2:1.26.3-16.el10_3.3.alma.1 | ✓ 0:2.4.63-13.el10_2.8 → 0:2.4.63-13.el10_3.9 | ✓ 1:3.5.9-1.el10_3.alma.1 → 1:3.5.10-1.el10_3.alma.1 | ✓ 0:8.12.1-6.el10 → 0:8.12.1-9.el10_3 | ✓ 1:21.0.13.0.9-1.2.el10.alma.1 → 1:21.0.13.1.2-1.2.el10.alma.1 | ✓ 1:22.23.4-1.el10_2 → 1:22.24.0-1.el10_3 |
| Rocky Linux 8 | – only nginx 1:1.14.1-9.module+el8.4.0+542+81547229 | ✓ 0:2.4.37-64.module+el8.10.0+1717+030a9fed → 0:2.4.37-65.module+el8.10.0+40532+8cc3a30c.14 | ✓ 1:1.1.1k-12.el8_9 → 1:1.1.1k-19.el8_10 | ✓ 0:7.61.1-34.el8 → 0:7.61.1-34.el8_10.21 | ✓ 1:21.0.3.0.9-1.el8 → 1:21.0.13.1.2-1.1.el8_10 | ○ nothing to fix in 1:26.12.1-1.module+el8.10.0+40468+7c6d81a0 (exit 2, see node-plan.log) |
| Rocky Linux 9 | ✓ 2:1.20.1-32.el9_9.1.rocky.0.1 → 2:1.20.1-32.el9_9.2.rocky.0.1 | ✓ 0:2.4.62-13.el9_8.9 → 0:2.4.62-13.el9_9.10 | ✓ 1:3.5.9-1.el9_9 → 1:3.5.10-1.el9_9 | ✓ 0:7.76.1-43.el9 → 0:7.76.1-44.el9_9.1 | ○ nothing to fix in 1:21.0.13.0.9-1.2.el9 (exit 2, see java-plan.log) | ○ nothing to fix in 1:26.12.1-2.module+el9.9.0+40425+093712cc (exit 2, see node-plan.log) |
| Rocky Linux 10 | ✓ 2:1.26.3-16.el10_3.1 → 2:1.26.3-16.el10_3.3 | ✓ 0:2.4.63-13.el10_2.8 → 0:2.4.63-13.el10_3.9 | ✓ 1:3.5.9-1.el10_3 → 1:3.5.10-1.el10_3 | ✓ 0:8.12.1-6.el10 → 0:8.12.1-9.el10_3 | ○ nothing to fix in 1:21.0.13.0.9-1.2.el10 (exit 2, see java-plan.log) | ○ nothing to fix in 1:22.23.4-1.el10_2 (exit 2, see node-plan.log) |
| RHEL (UBI 9) | – only nginx 2:1.20.1-32.el9_9.2 | – only httpd 0:2.4.62-13.el9_9.10 | – only openssl 1:3.5.10-1.el9_9 | – only curl 0:7.76.1-44.el9_9.1 | – only java-21-openjdk-headless 1:21.0.13.1.2-1.2.el9 | – only nodejs 1:26.15.0-1.module+el9.9.0+25579+99f564d0 |

Unsupported releases (must be refused): Fedora 44 ✓ refused, Oracle Linux 9 ✓ refused

✓ patched, rolled back by hand and automatically · – one version offered, nothing to patch · ○ no advisory for the installed version · ✗ failed · ? no result (job did not finish)
