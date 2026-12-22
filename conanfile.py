from conan import ConanFile
from conan.tools.cmake import CMake, CMakeToolchain, CMakeDeps, cmake_layout
from conan.tools.files import copy
import os


class AxiamCSdkConan(ConanFile):
    name = "axiam-c-sdk"
    version = "1.7.1"
    license = "Apache-2.0"
    url = "https://github.com/ilpanich/axiam-c-sdk"
    description = (
        "AXIAM C SDK — REST client conforming to CONTRACT.md "
        "§1–§7, §9–§11, §13 (incl. §6.1 mTLS)."
    )
    topics = ("iam", "authentication", "authorization", "axiam", "mtls")
    settings = "os", "compiler", "build_type", "arch"
    options = {"shared": [True, False], "fPIC": [True, False]}
    default_options = {"shared": False, "fPIC": True}

    # Consistent with CMakeLists.txt find_package(CURL)/find_package(OpenSSL).
    # Pin the newest libcurl on Conan Center: the older recipe revisions served
    # for 8.6.0/8.11.1 fail on Linux in _patch_autotools (stale "AC_CHECK_LIB(z,"
    # patch that no longer matches curl's configure.ac). That patch was removed
    # upstream, so the freshest published recipe revision builds cleanly.
    # openssl is pinned to the 3.5 LTS line (supported to April 2030): it sits
    # inside libcurl's accepted range (openssl/[>=3 <4]), whereas 3.2 reached
    # end of life in November 2025 and the newer 3.6 feature release goes EOL
    # in November 2026. 4.x is outside libcurl's range.
    requires = ("libcurl/8.24.0", "openssl/3.5.10")

    exports_sources = (
        "CMakeLists.txt",
        "cmake/*",
        "include/*",
        "src/*",
        "third_party/*",
        "LICENSE",
        "CONTRACT.md",
    )

    def config_options(self):
        if self.settings.os == "Windows":
            del self.options.fPIC

    def configure(self):
        if self.options.shared:
            self.options.rm_safe("fPIC")

    def layout(self):
        cmake_layout(self)

    def generate(self):
        deps = CMakeDeps(self)
        deps.generate()
        tc = CMakeToolchain(self)
        tc.variables["AXIAM_BUILD_TESTS"] = "OFF"
        # examples/ is not part of the packaged sources (not in exports_sources),
        # so keep the sample programs out of the Conan build.
        tc.variables["AXIAM_BUILD_EXAMPLES"] = "OFF"
        tc.variables["AXIAM_BUILD_SHARED"] = "ON" if self.options.shared else "OFF"
        tc.variables["AXIAM_BUILD_STATIC"] = "OFF" if self.options.shared else "ON"
        tc.generate()

    def build(self):
        cmake = CMake(self)
        cmake.configure()
        cmake.build()

    def package(self):
        cmake = CMake(self)
        cmake.install()
        copy(self, "LICENSE", src=self.source_folder,
             dst=os.path.join(self.package_folder, "licenses"))

    def package_info(self):
        self.cpp_info.libs = ["axiam"]
        self.cpp_info.set_property("cmake_file_name", "axiam-c-sdk")
        self.cpp_info.set_property("cmake_target_name", "axiam::axiam")
        if self.settings.os in ("Linux", "FreeBSD"):
            self.cpp_info.system_libs = ["pthread"]
