
#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SAMPLE_SIZE (1024U * 1024U)

double shannon_entropy(const uint8_t *buf, size_t len)
{
    size_t frequencies[256] = {0};
    double entropy = 0.0;

    if (buf == NULL || len == 0) {
        return 0.0;
    }

    for (size_t i = 0; i < len; ++i) {
        ++frequencies[buf[i]];
    }

    for (size_t i = 0; i < 256; ++i) {
        if (frequencies[i] != 0) {
            double probability =
                (double)frequencies[i] / (double)len;

            entropy -= probability * log2(probability);
        }
    }

    return entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    struct stat path_info;
    struct stat file_info;
    uint8_t *buffer;
    size_t used = 0;
    int fd;

    if (path == NULL || lstat(path, &path_info) != 0 ||
        S_ISLNK(path_info.st_mode) || !S_ISREG(path_info.st_mode)) {
        return -1;
    }

    fd = open(path, O_RDONLY | O_NOFOLLOW);

    if (fd < 0) {
        return -1;
    }

    if (fstat(fd, &file_info) != 0 ||
        !S_ISREG(file_info.st_mode)) {
        close(fd);
        return -1;
    }

    buffer = malloc(SAMPLE_SIZE);

    if (buffer == NULL) {
        close(fd);
        return -1;
    }

    while (used < SAMPLE_SIZE) {
        ssize_t amount =
            read(fd, buffer + used, SAMPLE_SIZE - used);

        if (amount > 0) {
            used += (size_t)amount;
        } else if (amount == 0) {
            break;
        } else if (errno != EINTR) {
            free(buffer);
            close(fd);
            return -1;
        }
    }

    close(fd);

    if (used == 0) {
        free(buffer);
        return 0;
    }

    {
        double entropy = shannon_entropy(buffer, used);
        free(buffer);

        return entropy >= threshold ? 1 : 0;
    }
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    DIR *directory;
    struct dirent *entry;
    struct stat dir_info;
    size_t count = 0;

    if (dir == NULL || flagged == NULL || max == 0) {
        return 0;
    }

    /* Reject symbolic links and non-directories. */
    if (lstat(dir, &dir_info) != 0 ||
        S_ISLNK(dir_info.st_mode) ||
        !S_ISDIR(dir_info.st_mode)) {
        return 0;
    }

    directory = opendir(dir);

    if (directory == NULL) {
        return 0;
    }

    while (count < max &&
           (entry = readdir(directory)) != NULL) {

        size_t dir_len;
        size_t name_len;
        size_t path_len;
        char *full_path;
        struct stat info;
        int result;

        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        dir_len = strlen(dir);
        name_len = strlen(entry->d_name);
        path_len = dir_len + name_len + 2;

        full_path = malloc(path_len);

        if (full_path == NULL) {
            break;
        }

        if (dir_len > 0 && dir[dir_len - 1] == '/') {
            (void)snprintf(full_path, path_len,
                           "%s%s", dir, entry->d_name);
        } else {
            (void)snprintf(full_path, path_len,
                           "%s/%s", dir, entry->d_name);
        }

        if (lstat(full_path, &info) != 0 ||
            !S_ISREG(info.st_mode)) {
            free(full_path);
            continue;
        }

        result = looks_encrypted(full_path, threshold);

        if (result == 1) {
            flagged[count++] = full_path;
        } else {
            free(full_path);
        }
    }

    closedir(directory);

    return count;
}

/* Assignment implementation complete. */
