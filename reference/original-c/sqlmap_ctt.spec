Name:           sqlmap-ctt
Version:        1.0.0
Release:        1%{?dist}
Summary:        CTT-Enhanced SQL Injection Testing Tool

License:        GPL-2.0-or-later
URL:            https://github.com/consciousness-project/sqlmap-ctt
Source0:        %{name}-%{version}.tar.gz

%define debug_package %{nil}

BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  libcurl-devel
BuildRequires:  rpm-build
Requires:       libcurl
Requires:       glibc

%description
sqlmap-CTT is a C-based SQL injection testing tool enhanced with Convergent Time Theory (CTT) principles, featuring 587 kHz resonance timing, hardware entropy, timeline convergence, and black hole amplification for vulnerability prioritization.

%package utils
Summary:        Userspace utilities for sqlmap-CTT
Requires:       %{name} = %{version}-%{release}

%description utils
Command-line utilities for sqlmap-CTT, including the main sqlmap-ctt binary.

%prep
%setup -q

%build
make all

%install
mkdir -p %{buildroot}%{_bindir}
mkdir -p %{buildroot}%{_datadir}/licenses/%{name}
install -m 755 sqlmap-ctt %{buildroot}%{_bindir}/
install -m 644 LICENSE %{buildroot}%{_datadir}/licenses/%{name}/

%files
%license LICENSE

%files utils
%{_bindir}/sqlmap-ctt

%changelog
* Sun Sep 14 2025 Americo Simoes <developer@consciousness.ai> - 1.0.0-1
- Initial release of sqlmap-CTT with CTT integration
