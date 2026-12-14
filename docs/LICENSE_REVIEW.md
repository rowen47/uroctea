# License and distribution review

The owner confirmed the existing MIT license for Uroctea. The original copyright ownership and attribution in LICENSE are preserved. This candidate does not change the notice.

The source export contains project source, documentation, and synthetic fixtures. It links against installed yaml-cpp and includes installed nlohmann/json and Linux UAPI headers at build time. It does not bundle dependency source, binaries, Docker images, or toolchain artifacts. Retain upstream notices if redistributing them later, and review the distributor's license notices before preparing binary packages. [nlohmann/json license](https://github.com/nlohmann/json/blob/develop/LICENSE.MIT) · [yaml-cpp license](https://github.com/jbeder/yaml-cpp/blob/master/LICENSE) · [Linux UAPI licensing rules](https://docs.kernel.org/process/license-rules.html)

The optional `iptables-xml` reference check invokes an installed executable and consumes its output. This source export does not distribute it. A future binary distribution needs a separate review of actual shipped files and dependencies.
