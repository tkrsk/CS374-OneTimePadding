#include <stdio.h>
#include <stdlib.h>
#include <time.h>

int main(int argc, char *argv[]) {
    srand(time(NULL));

    if (argc < 2) {
        fprintf(stderr, "USAGE: %s keylength\n", argv[0]);
        exit(1);
    }
    int keylength = atoi(argv[1]);

    char characters[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ ";

    for (int i = 0; i < keylength; i++) {
        int randomNum = rand() % 27;
        fprintf(stdout, "%c", characters[randomNum]);
    }
    fprintf(stdout, "\n");
    return 0;
}