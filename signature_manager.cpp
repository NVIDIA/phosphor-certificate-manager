#include "config.h"

#include "signature_manager.hpp"

#include <phosphor-logging/elog-errors.hpp>
#include <phosphor-logging/elog.hpp>
#include <phosphor-logging/log.hpp>
#include <sdbusplus/bus.hpp>
#include <sdbusplus/exception.hpp>
#include <sdbusplus/message.hpp>
#include <sdeventplus/source/base.hpp>
#include <sdeventplus/source/child.hpp>
#include <xyz/openbmc_project/Certs/error.hpp>
#include <xyz/openbmc_project/Common/error.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <system_error>
#include <utility>

namespace phosphor::certs
{
namespace
{
namespace fs = std::filesystem;
using ::phosphor::logging::commit;
using ::phosphor::logging::elog;
using ::phosphor::logging::entry;
using ::phosphor::logging::level;
using ::phosphor::logging::log;
using ::phosphor::logging::report;

using ::sdbusplus::xyz::openbmc_project::Certs::Error::InvalidCertificate;
using ::sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure;
using ::sdbusplus::xyz::openbmc_project::Common::Error::NotAllowed;
using NotAllowedReason =
    ::phosphor::logging::xyz::openbmc_project::Common::NotAllowed::REASON;
using InvalidCertificateReason = ::phosphor::logging::xyz::openbmc_project::
    Certs::InvalidCertificate::REASON;
using ::sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument;
using Argument =
    ::phosphor::logging::xyz::openbmc_project::Common::InvalidArgument;

// Returns false only if the file is still there
static bool removeSignatureFile(const fs::path& file)
{
    std::error_code ec;
    if (!fs::remove(file, ec) && ec)
    {
        log<level::ERR>("Failed to remove signature file",
                        entry("PATH=%s", file.c_str()),
                        entry("ERR=%s", ec.message().c_str()));
        return false;
    }
    return true;
}

} // namespace

SigManager::SigManager(sdbusplus::bus_t& bus, sdeventplus::Event& event,
                       const char* path, CertificateType type,
                       const std::string& installPath) :
    internal::sigManagerInterface(bus, path),
    bus(bus), event(event), objectPath(path), certType(type),
    sigInstallPath(installPath)
{
    try
    {
        // Create signature directory if not existing.
        // Set correct signature directory permissions.
        fs::path sigDirectory = sigInstallPath;
        try
        {
            if (!fs::exists(sigDirectory))
            {
                fs::create_directories(sigDirectory);
            }

            auto permission = fs::perms::owner_read | fs::perms::owner_write |
                              fs::perms::owner_exec;
            fs::permissions(sigDirectory, permission,
                            fs::perm_options::replace);
        }
        catch (const fs::filesystem_error& e)
        {
            log<level::ERR>("Failed to create directory",
                            entry("ERR=%s", e.what()),
                            entry("DIRECTORY=%s", sigDirectory.c_str()));
            report<InternalFailure>();
        }

        // restore any existing signature
        createSignatures();
    }
    catch (const std::exception& ex)
    {
        log<level::ERR>("Error in signature manager constructor",
                        entry("ERROR_STR=%s", ex.what()));
    }
}

SigManager::~SigManager()
{
    installedSignatures.clear();
    sigIdUnused.clear();
    sigIdCounter = 1;
}

std::string SigManager::add(const std::string sigString,
                            const SignatureFormat format)
{
    std::string sigObjectPath;
    if (isSignatureUnique(sigString))
    {
        auto signatureId = allocId();
        sigObjectPath = objectPath + "/signature/" +
                        std::to_string(signatureId);
        try
        {
            installedSignatures.emplace_back(std::make_unique<Signature>(
                bus, sigObjectPath, certType, sigInstallPath, *this, sigString,
                format));
        }
        catch (const std::exception& ex)
        {
            log<level::ERR>("Error in signature constructor",
                            entry("ERROR_STR=%s", ex.what()));
            releaseId(signatureId);
        }
    }
    else
    {
        elog<NotAllowed>(NotAllowedReason("Signature already exist"));
    }

    return sigObjectPath;
}

void SigManager::deleteAll()
{
    for (auto it = installedSignatures.begin(); it != installedSignatures.end();
         it++)
    {
        (*it)->deleteFile();
    }
    installedSignatures.clear();
    sigIdUnused.clear();
    sigIdCounter = 1;
}

void SigManager::deleteSignature(const Signature* const signature)
{
    const std::vector<std::unique_ptr<Signature>>::iterator& sigIt =
        std::find_if(installedSignatures.begin(), installedSignatures.end(),
                     [signature](const std::unique_ptr<Signature>& sig) {
        return (sig.get() == signature);
    });
    if (sigIt != installedSignatures.end())
    {
        auto signatureId =
            std::stoull(fs::path(signature->getObjectPath()).filename());
        releaseId(signatureId);
        (*sigIt)->deleteFile();
        installedSignatures.erase(sigIt);
    }
    else
    {
        log<level::ERR>("Signature does not exist",
                        entry("ID=%s", signature->signatureString().c_str()));
        elog<InternalFailure>();
    }
}

std::vector<std::unique_ptr<Signature>>& SigManager::getSignatures()
{
    return installedSignatures;
}

void SigManager::createSignatures()
{
    auto sigObjectPath = objectPath + "/signature/";

    // Check whether install path is a directory.
    if (!fs::is_directory(sigInstallPath))
    {
        log<level::ERR>("Signature installation path exists and it is "
                        "not a directory");
        elog<InternalFailure>();
        return;
    }

    for (auto& path : fs::directory_iterator(sigInstallPath))
    {
        try
        {
            // Assume here any regular file without extenstion name located in
            // signature directory contains signature body.
            if (fs::is_regular_file(path))
            {
                if (!path.path().extension().empty())
                {
                    continue;
                }
                auto signatureId = std::stoull(path.path().filename());
                // An interrupted write can leave an empty file. It never holds
                // a valid signature or owner, and keeping it makes every later
                // Add that reuses this id fail. If a file cannot be removed,
                // the id stays allocated so that no Add loads what is left.
                std::error_code ec;
                fs::path ownerPath = path.path().string() + ".owner";
                if (fs::file_size(path, ec) == 0 && !ec)
                {
                    log<level::ERR>("Removing empty signature file",
                                    entry("PATH=%s", path.path().c_str()));
                    // Owner first: an empty body left behind keeps the id
                    // allocated after a restart, an owner left behind would
                    // be loaded by the next Add on this id.
                    if (!removeSignatureFile(ownerPath) ||
                        !removeSignatureFile(path))
                    {
                        allocId(signatureId);
                    }
                    continue;
                }
                if (fs::file_size(ownerPath, ec) == 0 && !ec)
                {
                    log<level::ERR>("Removing empty signature owner file",
                                    entry("PATH=%s", ownerPath.c_str()));
                    if (!removeSignatureFile(ownerPath))
                    {
                        allocId(signatureId);
                        continue;
                    }
                }
                allocId(signatureId);
                try
                {
                    installedSignatures.emplace_back(
                        std::make_unique<Signature>(
                            bus, sigObjectPath + std::to_string(signatureId),
                            certType, sigInstallPath, *this));
                }
                catch (const std::exception& ex)
                {
                    log<level::ERR>("Error in signature constructor",
                                    entry("ERROR_STR=%s", ex.what()));
                    releaseId(signatureId);
                }
            }
        }
        catch (const InternalFailure& e)
        {
            report<InternalFailure>();
        }
        catch (const InvalidCertificate& e)
        {
            report<InvalidCertificate>(InvalidCertificateReason(
                "Existing certificate file is corrupted"));
        }
        catch (const std::invalid_argument& e)
        {
            report<InternalFailure>();
        }
    }
}

bool SigManager::isSignatureUnique(const std::string& sigString)
{
    if (std::any_of(installedSignatures.begin(), installedSignatures.end(),
                    [&sigString](const std::unique_ptr<Signature>& sig) {
        return sig->isSame(sigString);
    }))
    {
        return false;
    }
    else
    {
        return true;
    }
}

uint64_t SigManager::allocId(uint64_t id)
{
    // Have designated ID
    if (id != 0)
    {
        // Update the Unused IDs
        for (; sigIdCounter <= id; sigIdCounter++)
        {
            sigIdUnused.insert(sigIdCounter);
        }
        sigIdUnused.erase(id);
        return id;
    }

    // No designated ID
    if (!sigIdUnused.empty())
    {
        id = *sigIdUnused.begin();
        sigIdUnused.erase(id);
        return id;
    }
    else
    {
        return sigIdCounter++;
    }
}

void SigManager::releaseId(uint64_t id)
{
    sigIdUnused.insert(id);
}

} // namespace phosphor::certs
