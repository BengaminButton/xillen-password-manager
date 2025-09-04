package xillenpasswordmanager;

import java.util.HashMap;
import java.util.Scanner;

public class Main {
    public static void main(String[] args) {
        System.out.println("Автор: t.me/Bengamin_Button t.me/XillenAdapter");
        HashMap<String, String> passwords = new HashMap<>();
        Scanner scanner = new Scanner(System.in);
        System.out.println("Добро пожаловать в xillen-password-manager!");
        while (true) {
            System.out.print("Введите команду (добавить, получить, выход): ");
            String cmd = scanner.nextLine().trim().toLowerCase();
            if (cmd.equals("выход")) break;
            if (cmd.equals("добавить")) {
                System.out.print("Сервис: ");
                String service = scanner.nextLine();
                System.out.print("Пароль: ");
                String pass = scanner.nextLine();
                passwords.put(service, pass);
                System.out.println("Пароль сохранён.");
            } else if (cmd.equals("получить")) {
                System.out.print("Сервис: ");
                String service = scanner.nextLine();
                String pass = passwords.getOrDefault(service, "Не найдено");
                System.out.println("Пароль: " + pass);
            } else {
                System.out.println("Неизвестная команда.");
            }
        }
    }
}
